# Calls

Every managed call in the native code must end up as a call, property access, operator or language construct in the C#. `scripts/reconcile.py` checks this.

## Direct calls

Non-virtual methods, static methods, constructors, `base.M()` calls and calls the compiler could devirtualize (sealed types, sealed overrides) are direct calls to the method's own code. Il2CppDumper names them.

`get_X` / `set_X` / `add_X` / `remove_X` become property access and `+=` / `-=` on events. Operators (`op_Addition`, `op_Implicit`, ...) become the operator.

Arguments equal to a parameter's default value (visible in the callee's dump.cs declaration) may be omitted or written; both are the same call.

## Virtual calls

Shape: load `klass` from the receiver, load `{methodPtr, MethodInfo}` from `klass->vtable[slot]`, call `methodPtr(receiver, args..., MethodInfo)`.

```text
offset = vtable_offset + 16 * slot        (+8 for the MethodInfo half)
```

Find the method with that `Slot:` in dump.cs on the receiver's static type or its base classes; an override keeps its base method's slot. `System.Object` takes slots 0–3: `Equals`, `Finalize`, `GetHashCode`, `ToString`. The receiver's static type comes from where the value came from (a field's declared type, a parameter, a call's return type). `il2cpp_asm.py --header` prints `vtable slot N`; with other tools compute it from the offset.

## Interface calls

- Unity 2021 and later inline the lookup: walk `klass->interfaceOffsets` (`interface_offsets_count` entries of `{interface class, vtable offset}`) looking for the interface's TypeInfo, add the method's index within the interface, then call through the vtable. A miss calls a resolver helper.
- Older versions call a helper with the slot, the receiver and the interface TypeInfo, and get back `{methodPtr, MethodInfo}`.

The method is the interface member whose `Slot:` (in the interface's dump.cs declaration) equals the index added. Write it as an ordinary call on the receiver.

## Shared generic code

All instantiations over reference types share one body, which Il2CppDumper names with `object` (`Enumerable$$Where<object>`, `List<object>$$Add`). Value-type instantiations get their own bodies. The real instantiation is named by the MethodInfo passed as the last argument (`Method$System.Linq.Enumerable.Where<NormalGuest>()`), by TypeInfo slots, or by the delegate type. Restore with the real type arguments, not `object`.

Inside a shared body, types and methods come from runtime generic context (RGCTX) tables reached through the MethodInfo or the class; their entries are not named by the dump. Restore the generic operation (`new T()`, `default(T)`, `typeof(T)`, a call on `T`) from how the loaded value is used, and keep type parameters from the dump declaration. Do not invent constraints.

## Delegates and events

- Creating a delegate: allocate the delegate type (`System.Func<A, B>_TypeInfo`), then its `.ctor(target, MethodInfo)`. The MethodInfo names the target method: a lambda (`<>c.<Outer>b__N_M`, `DisplayClass...b__K`), a local function (`<Outer>g__Name|N_M`) or an ordinary method (method group). See [closures-linq.md](closures-linq.md).
- Invoking: a call to `DelegateType$$Invoke(d, args)` is `d(args)`. Newer versions inline `Invoke`: loads of the delegate's invoke pointer, MethodInfo and target fields followed by an indirect call or jump, with `d` itself passed along. A null test on `d` that skips the call is `d?.Invoke(args)`.
- An `add_X` / `remove_X` body that loops on `Delegate.Combine` / `Delegate.Remove` and `Interlocked.CompareExchange` is the default event accessor: restore `public event T X;`.

## Inlined callees

Recent IL2CPP versions inline trivial accessors and `[MethodImpl(MethodImplOptions.AggressiveInlining)]` methods, and the C++ compiler inlines further small methods within a source file. The callee's code then appears in the caller with no call. Signs:

- the code reads or writes another type's private fields (C# access rules make that impossible in the source);
- a raise-exception helper receives the MethodInfo of a different method (`Method$Bag.set_Limit()` inside `Inlining.SetLimit`): that method's code was inlined;
- a sequence matches the body of a small method in the dump; fetch that method and compare.

Restore the call or property access when the inlined sequence matches the callee's body. Example (verified on a build with known source): `SetLimit(Bag b, int n)` compiled to a null check, `if (b.count > n) throw new ArgumentOutOfRangeException("value"); b.limit = n;` with the raise helper given `Method$Bag.set_Limit()`; the source is `b.Limit = n;`. Never restore such a sequence as direct access to the private fields, and never conclude that the field is `internal`.

## One body, many names (identical code folding)

The linker merges identical bodies, so one address carries many method names and the name shown by a tool is arbitrary. Restore the member that was asked for, using its own declaration and the shared behaviour. Common shared bodies: `ret` (empty method), return 0/null/false, return 1/true, `return this.field` at one offset, `this.field = value`, a jump to a base constructor.

A shared `return this.<field>` body proves the accessor returns that field. It is an auto-property only if the dump shows a backing field named `<X>k__BackingField` and `[CompilerGenerated]` on the accessor; otherwise write `get { return field; }`.

## Unity specifics

- `UnityEngine.Object` equality goes through `op_Equality` / `op_Inequality` / `op_Implicit` (the "destroyed object" check): restore `obj == null`, `obj != null`, `if (obj)`.
- Vector and quaternion operators are usually inlined into float arithmetic. Three component-wise operations with the same operator, some with `0f` operands, are one vector expression (`p + new Vector3(0f, 0.5f, 0f)`). If the source form stays ambiguous, write the equivalent vector expression and say so.
- `MonoBehaviour` messages (`Awake`, `Update`, ...) are ordinary methods; coroutines started with `StartCoroutine` are iterator methods (see [state-machines.md](state-machines.md)).
