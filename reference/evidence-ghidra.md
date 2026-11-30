# Evidence from Ghidra

The scripts in `scripts/ghidra/` drive Ghidra headless: `ApplyIl2CppSymbols.java` imports names from `script.json`, `GhidraQuery.java` answers queries, `ghidra_query.py` wraps both and saves complete results as files.

## Project setup (once per binary)

```bash
mkdir -p /path/to/projects
analyzeHeadless /path/to/projects game \
  -import /path/to/GameAssembly.dll \
  -scriptPath /path/to/skill/scripts/ghidra \
  -postScript ApplyIl2CppSymbols.java /path/to/script.json
```

- `analyzeHeadless` is in Ghidra's `support/` directory (Homebrew: `$(brew --prefix ghidra)/libexec/support/analyzeHeadless`).
- The project name (`game`) and the imported program name (the file name, for example `GameAssembly.dll` or `UnityFramework`) are separate; queries name both.
- Check the loader and language in the log: `x86:LE:64` for Windows x64, AArch64 for Android/iOS. A proposed raw-binary import means the file is packed, encrypted, truncated or the wrong one. iOS: check `LC_ENCRYPTION_INFO_64`; nonzero `cryptid` means encrypted code.
- To re-apply symbols to an existing project, use `-process <program>` instead of `-import`. Pass `--signatures` to the importer only after the C types are imported.
- `script.json` addresses are RVAs; the importer adds the image base. If one known method lands in invalid memory, the dump and the image do not match.

## Queries

```bash
python3 scripts/ghidra/ghidra_query.py query \
  --project-location /path/to/projects --project-name game --program GameAssembly.dll \
  decompile 'name:Ns.Type$$Method'
```

| Selector | Meaning |
|---|---|
| `rva:0x123456` | Image-relative address (from `script.json`) |
| `va:0x180123456` | Loaded address |
| `name:Ns.Type$$Method` | Exact imported label (quote it) |

| Action | Use |
|---|---|
| `info` | Bounds, thunk status and every alias at the address (identical code folding) |
| `decompile` | Complete C, saved as `decompile.c`; use it only when the result says `complete: true` |
| `callees`, `callers`, `xrefs` | Direct edges; a missing edge does not exclude a virtual or delegate call |
| `disassemble` | Instructions, for local checks |

- Raise `--timeout` (seconds, default 120) for large `MoveNext` or dispatcher methods, together with `--process-timeout`.
- `batch decompile rva:0x... rva:0x...` fetches a known set of helpers in one run; do not use it to explore.
- `read decompile.c [--lines 1:120 | --around StringLiteral_12 --context 25]` re-reads a saved result.
- Find RVAs first with `scripts/query_script_json.py --json-path script.json --contains Fragment` (or `--rva`).

If a decompile stays incomplete after one retry with a much larger timeout, check `info` (thunk, offcut, wrong function start), then get complete evidence from `scripts/il2cpp_asm.py` (see [evidence-asm.md](evidence-asm.md)) or the GUI decompiler. Never restore from partial C or a call list.

## Reading Ghidra C

- Names: Il2CppDumper labels (`StringLiteral_N`, `X_TypeInfo`, `Method$...`) mark metadata slots; `FUN_...` are unnamed helpers ([runtime.md](runtime.md)).
- One wrong function signature spreads wrong types into callers (`undefined8`, odd field access). Compare the callee's signature with dump.cs, fix it in Ghidra, and decompile the caller again.
- Thunks: a body that only branches (`b` / `jmp`) forwards to its target; query the target.
- Value-type copies show as `memcpy`, `CONCAT`, or paired 8/16-byte assignments: one struct assignment.
- Pseudo-array and offset noise (`obj[40].monitor`, `*(byte *)(obj + 0x28c)`) and imported layout errors (overlapping fields such as `Color32`, open generic base classes) work as described in [evidence-ida.md](evidence-ida.md#reading-ida-pseudo-c): convert to an object offset and map it through dump.cs.
