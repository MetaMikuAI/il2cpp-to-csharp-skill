# il2cpp-to-csharp-skill

[简体中文](README.zh-CN.md)

An agent skill for restoring C# source of Unity IL2CPP game methods from the native binary and matching [Il2CppDumper](https://github.com/Perfare/Il2CppDumper) output.

It is not a one-click decompiler. It gives the agent the IL2CPP knowledge, procedure and tools to turn one method at a time into C# that does what the native code does, to recover lambdas, LINQ, iterators/coroutines and async/UniTask methods, and to mark what the evidence does not settle instead of guessing.

## Evidence sources

The IL2CPP knowledge is shared; only the way native code is read differs.

| Source | Needs |
|---|---|
| Built-in annotated disassembly (`scripts/il2cpp_asm.py`) | Python 3, `pip install capstone`. Android ARM64 `libil2cpp.so`, Windows x64 `GameAssembly.dll` |
| IDA Pro | IDA Pro with IDA MCP |
| Ghidra | Ghidra GUI or `analyzeHeadless` |
| Pasted text | Pseudo-C or assembly from any tool, pasted by the user |

All of them use Il2CppDumper output from the same build: `script.json` (required), `dump.cs` or `DummyDll/`, `stringliteral.json`, `il2cpp.h`.

## Installation

Copy the repository into its own directory under your client's skills root, named `il2cpp-to-csharp`. It needs `SKILL.md`, `reference/`, `scripts/` (and `agents/` for clients that read it).

Or ask the agent:

```text
Install the skill from https://github.com/MetaMikuAI/il2cpp-to-csharp-skill into this client's skills root: clone the repository there as a directory named `il2cpp-to-csharp`. If the directory already exists, ask me before replacing or merging it. Verify the layout and tell me whether I need to restart or open a new session.
```

## Preparation

1. Run Il2CppDumper on the game's binary and `global-metadata.dat`. Keep the output directory.
2. Pick an evidence source:
   - **No disassembler:** `pip install capstone`. Nothing else to prepare.
   - **IDA:** open the binary, wait for auto-analysis, run Il2CppDumper's `ida_with_struct_py3.py`, enable IDA MCP.
   - **Ghidra:** create a project with `scripts/ghidra/ApplyIl2CppSymbols.java` (see `reference/evidence-ghidra.md`).
3. Optional: open `DummyDll/Assembly-CSharp.dll` in dnSpy and export it as a C# project; the skill keeps its attributes when writing into it.

## Usage

```text
Use $il2cpp-to-csharp to restore Ns.Type.Method.
Binary: <path to GameAssembly.dll or libil2cpp.so>. Il2CppDumper output: <directory>.
```

A method can be given by name, RVA (`0x123456`) or VA. With IDA or Ghidra, say which one is ready (and, for Ghidra, the project location, project name and program name).

The agent fetches the method and its compiler-generated helpers, removes IL2CPP runtime plumbing, writes the C#, and checks it with `scripts/reconcile.py`: every managed call, string and type the native code uses must be accounted for. Unresolved spots are marked `/* HOLE: ... */`.

## Example

A method whose callee was inlined. Native code (Android ARM64, annotated by `scripts/il2cpp_asm.py`):

```text
4d2aec  cbz     x0, #0x4d2b08
4d2af0  ldr     w8, [x0, #0x18]
4d2af4  cmp     w8, w1
4d2af8  b.gt    #0x4d2b0c
4d2afc  str     w1, [x0, #0x20]
...
4d2b10  ldr     x0, [x0, #0x4c8]    ; System.ArgumentOutOfRangeException_TypeInfo
4d2b24  ldr     x0, [x0, #0x4d0]    ; string "value"
4d2b38  bl      #0x6366b8           ; System.ArgumentOutOfRangeException$$.ctor
4d2b40  ldr     x0, [x0, #0x4d8]    ; Method$Corpus.Bag.set_Limit()
4d2b50  bl      #0x44a7dc           ; sub_44a7dc
```

`sub_44a7dc` takes the new exception and a MethodInfo and never returns: it raises the exception. The code writes `Bag`'s private fields, and the exception is raised on behalf of `Bag.set_Limit()`: the setter was inlined. Restored:

```csharp
public static void SetLimit(Bag b, int n)
{
    b.Limit = n;
}
```

## Layout

```text
SKILL.md                     entry point: inputs, evidence sources, workflow, rules, trigger table
reference/
  evidence-asm.md            reading scripts/il2cpp_asm.py output; calling conventions
  evidence-ida.md            IDA MCP tools, naming, pseudo-C noise
  evidence-ghidra.md         Ghidra project setup and queries
  runtime.md                 object layout, runtime helpers, checks, exceptions, statics
  calls.md                   virtual/interface/generic calls, delegates, inlining, identical code folding
  closures-linq.md           lambdas, closures, local functions, LINQ
  state-machines.md          iterators, coroutines, async/UniTask
  values.md                  strings, formatting, switches, enums, constants, structs
  output.md                  what to return and how to write it
  step-by-step.md            fixed procedure for one method
scripts/
  il2cpp_asm.py              annotated disassembly of one method (needs capstone)
  reconcile.py               checks restored C# against the native evidence
  query_script_json.py       method lookup in script.json
  lookup_strings.py          string literal lookup in stringliteral.json
  field_offset.py            decompiler pseudo-array noise to offsets
  ghidra/                    Ghidra headless wrapper and symbol importer
agents/openai.yaml           display metadata for clients that use it
```

## Limits

Output quality depends on the model and on complete evidence. The built-in disassembler reads 64-bit ELF (ARM64, x86-64) and 64-bit PE; for 32-bit ARM or iOS Mach-O use IDA, Ghidra or pasted text. Restored code is a reconstruction: check it against the native code, the dump and the game's behaviour before relying on it.

## License

MIT
