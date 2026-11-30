# Evidence from IDA Pro (IDA MCP)

## Setup (by the user)

1. Open the native image in IDA and let auto-analysis finish.
2. Run Il2CppDumper's `ida_with_struct_py3.py` on the database: it names methods, metadata slots and string literals and imports the `il2cpp.h` types. Back up the database afterwards.
3. Enable the IDA MCP plugin. Check the connection with one `get_function_by_address` call before analysis; if it fails, ask the user to fix it.

## Tools

| Use | Tool |
|---|---|
| Find a function | `get_function_by_address(VA)`; `get_function_by_name(exact name)`; else `list_globals_filter("fragment")` on `Method$` globals (4+ characters), then `get_xrefs_to` |
| Read a function | `decompile_function(VA)`; `disassemble_function(VA)` for local checks (one offset, a thunk, a folded body) |
| Relations | `get_callees(VA)`; `get_xrefs_to(VA)`; `get_callers` only on named, non-`sub_` functions with few callers |
| Point reads | `data_read_dword/qword/string(addr)`, `read_memory_bytes(addr, size)` for a constant |

Never use `list_functions` (ignores its filter and dumps from address 0), `list_globals`, `list_strings` or `list_strings_filter` (huge, can hang IDA), `get_callers` on `sub_…` helpers (thousands of callers), or `get_metadata` to guess source file paths (only for the image base).

## Names in IDA

`<` and `>` become `_` in both function names and `Method$` globals; `$` stays in function names (`Type$$Method`) but becomes `_` in `Method$` globals.

| C# | IDA function | `Method$` global |
|---|---|---|
| `Ns.T.<Run>d__67.MoveNext` | `Ns.T._Run_d__67$$MoveNext` | `Method$Ns.T._Run_d__67.MoveNext()` |
| `Ns.T.<>c.<Run>b__67_0` | `Ns.T.__c$$_Run_b__67_0` | `Method$Ns.T.__c._Run_b__67_0()` |
| `Ns.T.<Run>g__Local|67_1` | `Ns.T$$_Run_g__Local_67_1` | `Method$Ns.T._Run_g__Local_67_1()` |

To turn a `Method$` name into a function name: drop `Method$` and `()`, then put `$$` between the type and the method. Search short unique fragments (`Run_b__67`, `DisplayClass67_0`). `get_callers` may return call-site addresses; `decompile_function` on such an address moves to the function start.

To find a `MoveNext`: the wrapper's `..._d__N_TypeInfo` or builder `Start<..._d__N>` MethodInfo names the type; query `Type._Method_d__N$$MoveNext`, or use `script.json` (`scripts/query_script_json.py --contains`) for the exact RVA. A wrapper ending in `jmp rel32` jumps to `next instruction + rel32`.

## Complete evidence

`decompile_function` output can be truncated or fail (`local variable allocation has failed`, missing end). Retry once. If it is still incomplete, get complete evidence another way before restoring anything: run `scripts/il2cpp_asm.py` on the same method (see [evidence-asm.md](evidence-asm.md)), or ask the user to copy the full pseudo-C from IDA. `get_callees` alone is never enough. If IDA times out twice in a row, ask the user to restart it; do not retry indefinitely.

## Reading IDA pseudo-C

- **Slots.** `StringLiteral_N` (resolve via [values.md](values.md)); `X_TypeInfo`, `Method$...`: metadata slots. The `if (!byte_XXXX) { sub_(&slot); ...; byte_XXXX = 1; }` block at the top is metadata initialization.
- **Virtual calls.** `obj->klass->vtable._N_Name.methodPtr(obj, ..., obj->klass->vtable._N_Name.method)`: the `il2cpp.h` VTable types already carry slot names; otherwise `_N` is the slot number.
- **Helpers.** `sub_…` calls are identified by call-site shape ([runtime.md](runtime.md)); decompile one level when unsure.
- **Folded bodies.** `get_function_by_address` returns one of the names sharing a body; trust the body, not the name.

Pseudo-array noise appears when IDA types a pointer too small or wrong: `BYTE4(Instance[40].monitor)`, `LOBYTE(obj[1].klass)`, `*(_OWORD *)&obj[2].fields.x`. These are offsets, not arrays or fields named `klass`/`monitor`:

```text
object offset = index * sizeof(element type) + member offset (klass 0, monitor 8, fields 0x10) + BYTEn/LOBYTE extra
python scripts/field_offset.py --object-size 0x10 --index 0x28 --member monitor --byte-offset 4   # -> object 0x28C, Fields 0x27C
```

Map the object offset through dump.cs (object-relative) or `*_Fields` (object offset − 0x10). Consecutive `movups` stores after mapping are one struct copy.

## Layout errors in imported types

- **Overlapping fields imported in sequence.** `UnityEngine_Color32_Fields` imported as `{int rgba; byte r, g, b, a}` (8 bytes instead of 4) shifts every later field of a containing type by 4 bytes per `Color32`. Any explicit-layout struct can do this. Check the struct size; map through dump.cs offsets.
- **Open generic base classes.** A base like `Panel<TOpen, TClose>` imported with each type parameter as an 8-byte pointer shifts later fields when the closed type argument is a larger struct (`drift = sizeof(actual) - 8`), unless IDA has the closed type.

In both cases the native offset is right and IDA's field name is wrong: take the name from dump.cs.
