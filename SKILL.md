---
name: il2cpp-to-csharp
description: Restore C# source for methods of a Unity IL2CPP game (GameAssembly.dll, libil2cpp.so) from native code plus matching Il2CppDumper output. Works from annotated disassembly produced by a bundled script (no IDA or Ghidra needed), from IDA Pro MCP, from Ghidra, or from pseudo-C/assembly the user pastes. Use for a method name/VA/RVA, string literals, virtual and interface calls, switches, lambdas and closures, LINQ, iterator/coroutine and async/UniTask state machines, inlined callees, and IL2CPP runtime-helper cleanup. Not for Mono/.NET assemblies, general native decompilation, or exploit development.
---

# IL2CPP to C#

Restore one requested method at a time into C# that does what the native code does. Correctness comes first, readability second: every statement must be backed by evidence, and what the evidence does not settle is marked, never filled in.

## Inputs

All from the same build:

- The native image: `GameAssembly.dll` (Windows), `libil2cpp.so` (Android), `UnityFramework` (iOS).
- Il2CppDumper output: `script.json` (required), `dump.cs` or `DummyDll/` (declarations, field offsets, `Slot:` numbers, attributes), `stringliteral.json`, `il2cpp.h`.
- Optional: a C# stub project exported from `DummyDll` (its attributes must be preserved in the output).

If the image and dump may come from different builds, check one known method address first.

## Pick an evidence source

Use the first one available and read its file before the first method:

| Available | Read |
|---|---|
| IDA Pro with IDA MCP | [reference/evidence-ida.md](reference/evidence-ida.md) |
| Ghidra (GUI or `analyzeHeadless`) | [reference/evidence-ghidra.md](reference/evidence-ghidra.md) |
| Neither: Python 3 + `pip install capstone` | [reference/evidence-asm.md](reference/evidence-asm.md) (`scripts/il2cpp_asm.py`) |
| Only text the user pastes (pseudo-C or assembly from any tool) | Work from the paste; ask for every helper body you need, and for the complete body if it looks cut off |

Everything below applies to all sources. Knowledge about IL2CPP itself lives in `reference/` and is shared.

## Workflow

1. **Locate.** Resolve the request to a `script.json` method (name, RVA, aliases). Read its `dump.cs` declaration: attributes such as `[AsyncStateMachine]` / `[IteratorStateMachine]` mean the body is in a `MoveNext`.
2. **Get complete evidence** for the method and for every compiler-generated helper it uses (lambdas `b__`, local functions `g__`, closures `DisplayClass`, `MoveNext`). Partial output is not evidence; get the rest before restoring.
3. **Strip runtime plumbing** only after identifying it: metadata initialization, class-init guards, write barriers, null/bounds/cast checks, exception transport. See [reference/runtime.md](reference/runtime.md).
4. **Recover calls**: direct, virtual (slot to `dump.cs` `Slot:`), interface, generic shared code, delegates, and callees the compiler inlined. See [reference/calls.md](reference/calls.md).
5. **Rebuild source constructs** from their lowered shape, using the trigger table below.
6. **Write the C#** following [reference/output.md](reference/output.md), marking holes.
7. **Reconcile**: save the evidence you used and run `python scripts/reconcile.py restored.cs evidence1.txt [...] [--inlined callee.txt ...]` (`--inlined`: bodies of callees whose inlined code you wrote as calls). Fix or explain every item it reports. A clean report does not prove conditions, order or arithmetic: re-read those against the evidence.

## Hard rules

- Never invent a string, identifier, constant, condition, enum label, branch, call or argument. A string comes only from `stringliteral.json` or the script's annotation, a name only from the dump.
- Keep conditions, branch structure, evaluation order, call order and side effects exactly as the native code has them. Merge switch arms only when they share code natively.
- Map numbers to enum members only through explicit values in the dump.
- When evidence is missing or ambiguous, write `/* HOLE: what is unknown */` at that spot and say what would settle it. Do not smooth it over with plausible code.
- Do not add error handling, logging, comments or features that the native code does not have.
- Preserve metadata attributes (`[Token]`, `[Address]`, `[FieldOffset]`, `[CompilerGenerated]`, ...) from a supplied stub.
- Example names and addresses in this skill illustrate patterns; never copy them into a result.

## Trigger table

Read the file when the trigger appears; it is required, not optional.

| Trigger in the evidence | Read |
|---|---|
| Unnamed function (`sub_…`, `FUN_…`) called; null/bounds/cast checks; allocation; statics; boxing; `try`/`catch`/`finally`, `lock`, `using` | [reference/runtime.md](reference/runtime.md) |
| Call through a vtable or interface table; shared generic code (`<object>`, `__Canon`); delegate `Invoke`; events; a callee's code appearing inline; one body with many names (ICF); value types passed or returned | [reference/calls.md](reference/calls.md) |
| `<>c`, `<>9__N_M`, `b__N_M`, `DisplayClassN_M`, `g__Name|N_M`; `System.Linq.Enumerable` calls | [reference/closures-linq.md](reference/closures-linq.md) |
| `<Name>d__N`, `MoveNext`, `<>1__state`, `<>2__current`, awaiters, `AsyncTaskMethodBuilder`, `AsyncUniTaskMethodBuilder`, UniTask | [reference/state-machines.md](reference/state-machines.md) |
| String literals, `String.Concat` / `String.Format`, switch or enum cascades, float constants, `InitializeArray`, struct copies | [reference/values.md](reference/values.md) |
| Writing the final answer (style, properties, events, attributes, holes) | [reference/output.md](reference/output.md) |
| Following the workflow step by step, or a first restoration with this skill | [reference/step-by-step.md](reference/step-by-step.md) |

## Scripts

Run from the skill root with Python 3.

- `scripts/il2cpp_asm.py`: annotated disassembly of one method (ELF AArch64/x86-64, PE x64). Needs `capstone`.
- `scripts/reconcile.py`: checks restored C# against the evidence (calls, strings, types).
- `scripts/query_script_json.py`: find methods in `script.json` by name fragment or address.
- `scripts/lookup_strings.py`: resolve `StringLiteral_N`, RVA or VA to the string.
- `scripts/field_offset.py`: turn decompiler pseudo-array noise into object and field offsets.
- `scripts/ghidra/`: Ghidra headless wrapper and symbol importer (see the Ghidra file).
