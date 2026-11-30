# IL2CPP runtime plumbing

What IL2CPP adds around the C# semantics, how to recognize it in any evidence source, and what it becomes in C#. Remove plumbing only after identifying it; anything that touches application fields, calls application methods or computes values is source.

## Memory layout (64-bit)

| Object | Layout |
|---|---|
| Any reference object | `klass` +0x0, `monitor` +0x8, instance fields from +0x10 (32-bit targets: header 0x8) |
| Array `T[]` | header, `bounds` +0x10, length +0x18 (code compares its low 32 bits), elements from +0x20 |
| `string` | header, length (int32) +0x10, UTF-16 chars from +0x14 |
| Boxed value type | header, then the value from +0x10 |
| Delegate | header, then method pointer, target and MethodInfo fields (layout varies by version); created by allocation + `.ctor(target, MethodInfo of the target method)` |

Il2CppDumper `dump.cs` offsets: instance fields of classes are object-relative (first field at 0x10); fields of structs are relative to the struct's start; static fields are relative to the class's static-field block. IDA/Ghidra `*_Fields` structures are object offset minus 0x10.

`Il2CppClass` fields used by generated code (offsets vary by Unity version; `il2cpp_asm.py --header` prints this build's): `element_class` (array element type), `interfaceOffsets` (interface → vtable offset pairs), `static_fields` (pointer to the static-field block; 0xB8 in the Unity 2021.3 and 2022.3 builds checked), `typeHierarchy` / `typeHierarchyDepth` (cast checks), `cctor_finished` (`cctor_finished_or_no_cctor` from 2022), `interface_offsets_count`, `rank`, `vtable` (array of `{methodPtr, MethodInfo*}`, 16 bytes per slot).

## Recognizing helpers

Native helpers are unnamed in shipped binaries. Identify them by call-site shape; a single signal is not enough. `il2cpp_asm.py` names a helper only when it is (or jumps straight to) an exported `il2cpp_*` function or an import.

| Call-site shape | Helper | C# |
|---|---|---|
| In the method prologue, behind a one-byte "initialized" flag, called once per metadata slot (argument: the slot's address) | lazy metadata initialization (`il2cpp_codegen_initialize_runtime_metadata`; Unity < 2020.2: one call with a method index) | nothing |
| Argument: a slot's content, result: the usable pointer; on cold paths | inline metadata resolve | nothing; the slot is what is used |
| Loads a TypeInfo, tests `cctor_finished` (and on older versions a has-cctor bit), calls with the TypeInfo | class initialization (`il2cpp_runtime_class_init`) | nothing; the static access that follows is source |
| After a reference store into a heap object or static field; arguments: the field address and the value | GC write barrier | nothing; the store is source |
| Reached when an object is null (`cbz`, `test + je`), no arguments, never returns | NullReferenceException | nothing (implicit) |
| Reached when an unsigned compare of an index against `array+0x18` fails, never returns | IndexOutOfRangeException | nothing (implicit) |
| Argument: TypeInfo; result becomes `this` of a `.ctor` call or has fields written | object allocation (`il2cpp_object_new`) | `new T(...)` |
| Arguments: an array TypeInfo (`T[]_TypeInfo`) and a length | array allocation (`il2cpp_array_new_specific`) | `new T[n]` |
| Arguments: a value-type TypeInfo and the address of a value; result used as `object` | boxing (`il2cpp_value_box`) | implicit boxing |
| Arguments: an exception object and a MethodInfo; never returns | raise exception | `throw` |
| Arguments: object and TypeInfo; returns the object or null | type test (`IsInst`) | `as T` / `is T` |
| Arguments: object and TypeInfo after a failed type test; never returns | invalid cast | `(T)x` |
| Element class of the target array compared with the stored value's class; on mismatch a helper that throws | array covariance store check | a plain `a[i] = v` |
| After an inline search of `interfaceOffsets` fails; returns a vtable entry | interface method resolution | interface call (see [calls.md](calls.md)) |

`il2cpp_asm.py` lists each unnamed helper with `[creates XException]` when the helper builds a runtime exception by name: that settles null, bounds, division, cast and array-store throw helpers. Treat `il2cpp_*` names, `Il2CppExceptionWrapper` and `__cxa_*` imports as supporting evidence, never as permission to delete a whole helper that also does other work.

## Checks inserted by IL2CPP

- **Null checks** before field access and calls. Drop them. An explicit source check (`if (x == null) ...`) branches to normal code instead of a non-returning helper.
- **Bounds checks** on array element access. Drop them.
- **Casts** on sealed classes compare `klass` with the target TypeInfo directly; on other classes they compare `typeHierarchy[depth-1]` after a depth test; interfaces go through a helper. A null input passes a cast. If the result is kept or null-tested it is `as` / `is`; if failure throws it is `(T)x`.
- **Array stores** of references into arrays whose element type is not sealed check covariance. Drop the check.
- **Integer division** is checked only if the build enabled it (`--enable-divide-by-zero-check`): a zero test on the divisor leading to a DivideByZeroException helper. Drop it. `checked` arithmetic shows as overflow tests followed by an OverflowException helper: keep `checked(...)`.

## Statics and class initialization

A static field access loads the class's TypeInfo, may run the class-init guard, loads `static_fields`, then reads or writes at the dump.cs static offset. Restore as `Type.Field`. The guard appears only for classes that need initialization; drop it. Its position is not evidence of statement order; take order from the accesses themselves.

## Exceptions, finally, lock, using

- `throw new E(args)`: allocation, `.ctor` call, raise helper whose MethodInfo argument names the method whose code threw. When that MethodInfo names a different method than the one being restored, the throw came from an inlined callee (see [calls.md](calls.md)).
- `throw;` inside a catch: a rethrow helper with the caught exception.
- **try/catch on Android (clang).** Managed exceptions travel as C++ exceptions wrapping the managed object. A landing pad receives the unwind object (x0) and a selector (w1); `cmp w1, #N` picks the handler. `__cxa_begin_catch(x0)` returns the wrapper, whose first field is the managed exception; its `klass` is tested against the catch clause's TypeInfo with a type-test helper. Match: `__cxa_end_catch`, then the handler code. No match: the wrapper is thrown again (`__cxa_allocate_exception` + `__cxa_throw`, or a rethrow helper).
- **try/catch on Windows (MSVC).** Handlers are catch funclets (see [evidence-asm.md](evidence-asm.md)); the type test inside them works the same way.
- **try/finally.** The finally body is either duplicated on the normal and exceptional paths, or shared: the normal path enters it with "no exception" (0) in a register, the catch-all landing pad stores the caught managed exception in that register and jumps to the same code, and after the body a non-null saved exception is rethrown. Write the finally once.
- **Optimizer moves around try regions.** Calls the C++ compiler proves cannot throw may sit outside the native try range, and identical tails are merged across paths: `return F(v);` at the end of a try and `return F(-1);` in a catch can become one tail call that receives v or -1. Restore one copy per source path (in the try and in the catch); a single call after the try/catch is only equivalent when the call cannot throw.
- `lock (o) { ... }`: `Monitor.Enter(o, ref taken)`, body, then in the finally `if (taken) Monitor.Exit(o)`.
- `using (var r = ...) { ... }`: finally with `if (r != null) r.Dispose()`. The C# compiler always calls `Dispose` through `IDisposable`, so the interface dispatch says nothing about the variable's declared type: write `var` or the created type.
- `foreach` over `List<T>`, `Dictionary<,>` and other struct enumerators: `GetEnumerator()` into a stack struct, a `MoveNext()` loop, `Current` (often inlined into a field read of the enumerator), and `Dispose()` in a finally. Over an array, `foreach` compiles to an index loop; either C# form is equivalent.

## Allocation and construction

- `new T(args)`: allocation, then `T..ctor(obj, args)`. A constructor that only calls `object..ctor` may be omitted by the compiler; `new T()` still applies.
- Struct construction has no allocation: a `.ctor` call on a stack address, or the field writes inlined.
- Field initializers and base constructor calls are inside the `.ctor` body; restore them as initializers only if every constructor writes them identically before the base call.
- Array initializers (`new[] { 1, 2, 3 }`) are element stores, or `RuntimeHelpers.InitializeArray` with a static data field (see [values.md](values.md)).
