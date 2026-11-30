# Evidence from annotated disassembly (no IDA or Ghidra)

`scripts/il2cpp_asm.py` disassembles one method and names everything Il2CppDumper knows about. Reading it is slower than reading pseudo-C, but it is complete: nothing is truncated or retyped by a decompiler.

## Setup and use

```bash
pip install capstone
python scripts/il2cpp_asm.py GameAssembly.dll script.json 'Ns.Type$$Method' \
    --dump dump.cs --header il2cpp.h > m.txt
```

- Selector: exact `script.json` name (`Ns.Type$$Method`, nested types as `Outer.<>c__DisplayClass5_0$$<Run>b__0`), a unique substring, or `0xRVA`. An ambiguous substring prints the candidates.
- Always pass `--dump` (declaration, attributes, fields, callee signatures with default arguments) and `--header` (Il2CppClass offsets, vtable slot numbers).
- Loading a large `script.json` takes a few seconds per call. Save each output to a file: you need the files for `scripts/reconcile.py`.
- Supported: ELF64 AArch64 (Android), ELF64 x86-64, PE32+ x64 (Windows). For other images (32-bit ARM, iOS Mach-O), ask the user to paste disassembly or pseudo-C.

## Reading the output

Header lines:

- `rva A-B (.pdata)`: exact bounds from the PE unwind table. `(up to the next known method)`: ELF has no such table, so the range ends at the next address Il2CppDumper knows. A note says when the range was capped.
- Every `script.json` name sharing this body, the requested one first. More than one means identical code folding (see [calls.md](calls.md)); restore the member that was asked for, using its own declaration.
- `C#:` the dump.cs declaration with attributes and its vtable slot; `fields:` the declaring type's fields with offsets.
- `Il2CppClass:` offsets for this build, and whether they were checked against exported accessors in the binary. Unchecked offsets come from `il2cpp.h`, which can be wrong for newer Unity versions after `instance_size`; confirm a late offset from how the code uses it.

Annotations after `;` (those that depend on a register's earlier value are only given when every path to the instruction agrees on it):

| Annotation | Meaning |
|---|---|
| `X_TypeInfo`, `X_var`, `Method$X.Y()` | Address of a runtime metadata slot: a class, a type, or a MethodInfo |
| `string "..."` | String literal slot; the value is exact |
| `Ns.Type$$Method` on a call | Direct call to a managed method. `(+N identical-code aliases)`: the name is one of several sharing that body; the real target is named by the MethodInfo passed as the last argument |
| `fn Ns.Type$$Method` | The address of a managed method used as data |
| `import X` / `il2cpp_x` | Imported function, or exported IL2CPP API |
| `sub_XXXX` | Unnamed native function, usually runtime machinery; see the summary at the end and [runtime.md](runtime.md) |
| `float 0.75`, `double ...`, `float4 (...)` | Constant loaded from memory or built in a register |
| `vtable slot N` | Load or call through a klass pointer at the vtable offset for slot N; match `Slot: N` in dump.cs of the receiver's static type |
| `runs out-of-line copy of: ...` | AArch64 linkers move a load that follows `adrp` out of line (Cortex-A53 erratum fix): the `b` executes that instruction and comes back. Read it as if it stood there |
| `switch: 0->addr, 1->addr` | Decoded jump table; `.data N bytes of switch table` marks the table bytes |
| `[... lazy metadata init ...]` | The method's metadata-initialization prologue, folded; it lists every type, method and string the method uses |
| `&0x...` | A global address the dump does not name (flags, runtime globals) |

After the listing:

- `unnamed native functions called here`: call count and first instructions of each `sub_`, plus `[creates XException]` when the helper builds that runtime exception (null, bounds, division, cast and array-store throw helpers). Identify the rest by call-site shape with [runtime.md](runtime.md).
- `managed callees`: the C# declaration of each called method, including default argument values that explain constant arguments.

## Calling conventions

IL2CPP adds a hidden last argument, `const MethodInfo*` (often null for non-generic calls). Instance methods take `this` first.

| | AArch64 (Android) | x64 Windows (MSVC) | x86-64 ELF |
|---|---|---|---|
| Integer/pointer args | x0–x7 (w for 32-bit) | rcx, rdx, r8, r9, then stack from `[rsp+0x20]` | rdi, rsi, rdx, rcx, r8, r9 |
| Float args | s0–s7 / d0–d7, numbered separately | xmm0–xmm3 by argument position | xmm0–xmm7, numbered separately |
| Return | x0 / s0 / d0 | rax / xmm0 | rax / xmm0 |
| Struct ≤ 16 bytes | in registers; float-only structs (Vector2/3/4, Quaternion, Color) in s0–s3 | only sizes 1, 2, 4, 8 in a register; others passed by pointer | in registers by class |
| Larger struct return | caller memory in x8 | hidden pointer as the first argument, returned in rax | hidden pointer in rdi |

So on Windows a method returning `Vector3` takes the result address in rcx and shifts the real arguments right; on Android it returns in s0, s1, s2.

On AArch64 a float-only struct of up to four members (same type) takes consecutive float registers, after the float arguments before it: `M(float a, Vector3 b, double c)` receives a in s0, b in s1–s3, c in d4. If too few registers remain, the whole struct goes on the stack. A struct of three doubles returns in d0–d2.

## Compiler artifacts

- **Exception handling.** MSVC puts catch and finally handlers in funclets: separate functions in `.pdata`, sometimes inside the range, sometimes outside. A `finally` that only disposes an enumerator or exits a lock is restored from the `foreach`/`lock`/`using` shape (see [runtime.md](runtime.md)). Clang (Android) keeps landing pads at the end of the function, calling `__cxa_begin_catch` / `__cxa_end_catch` imports.
- **Duplicated code.** Optimizers copy small blocks (for example the interface-dispatch lookup or a `finally` body) onto several paths. The same sequence on two paths usually is one statement in source.
- **Tail calls.** `b`/`jmp` to another function at the end is a call followed by `return`.
- **Constants** are folded: `x * 7` may appear as `(x << 3) - x`; division by a constant becomes a multiply-high sequence.

## Working on large methods

1. Read the header and the folded prologue: they list every type, method and string involved.
2. Find the state dispatch (`switch:` on the state field) for a `MoveNext`, then build the state table (see [state-machines.md](state-machines.md)) before writing code.
3. Restore the outer skeleton, then fetch each helper (`b__`, `g__`, nested `MoveNext`) with its own call.
4. Follow each value through registers and stack slots to its use; write down what each callee-saved register and stack slot holds when it is first set.
