# Strings, constants, switches, structs

## String literals

A literal lives in a metadata slot. Its value comes from exactly one of:

- the `string "..."` annotation of `scripts/il2cpp_asm.py` (exact, from `script.json`);
- `stringliteral.json` via `scripts/lookup_strings.py` (`StringLiteral_N`, or the slot's RVA / VA):

  ```bash
  python scripts/lookup_strings.py --json-path stringliteral.json StringLiteral_8179
  python scripts/lookup_strings.py --json-path stringliteral.json --rva 0x4222200
  python scripts/lookup_strings.py --json-path stringliteral.json --from-file decompile.c
  ```

  `StringLiteral_N` is normally the N-th entry (1-based); if that ever disagrees, trust the RVA.

If neither is available, write `"StringLiteral_N" /* HOLE: unresolved, RVA 0x... */`. Never derive a string from context; guessed strings are almost always wrong.

Searching `stringliteral.json` for a value (for example an API route seen in captured traffic) finds where a string is used. That is for locating code, not for restoring a method.

## Concatenation and formatting

| Native | C# |
|---|---|
| `String.Concat(a, b)` … up to 4 operands, or `Concat(string[])` | `a + b + ...` or an interpolated string |
| `String.Format(fmt, args...)` with a constant format | interpolated string with the same placeholders, formats and alignments |
| Dynamic format string | keep `String.Format` |

Placeholder `{k}` is the k-th argument after the format, in native order (boxing calls show the order). Keep repeated or reordered placeholders, `{0:0.00}`, `{0,8}`, escaped braces and culture overloads exactly. Boxing for formatting disappears in C#.

## Switches and enums

- **Compare chains and subtraction cascades** (`v -= 1; if (v == 0) ...`) and **binary search trees** of compares are a `switch` or `if`/`else if` chain. Map each arm to its case value precisely; arms that share code natively are `case A: case B:`; otherwise keep them separate.
- **Jump tables** (`switch:` annotation, or a decompiler `switch`): the table index is the case value minus the lowest case. Several indexes jumping to the default target are values not handled.
- **String switch**: a call to `<PrivateImplementationDetails>.ComputeStringHash`, compares of the hash, then `String.op_Equality` against literals is `switch (s) { case "literal": ... }`. Small string switches are plain `op_Equality` chains, indistinguishable from `if`/`else if`.
- **Enums**: map numbers through the explicit values in dump.cs (`public const T Name = 3;`). Never number members by declaration order. For `[Flags]` enums, combine members.
- `bool` values are tested on their low bit (`tbz w0, #0`, `test al, 1`).

## Numeric constants

- Floats come from memory (`il2cpp_asm.py` annotates `float 0.75`) or from integer bit patterns moved into a float register (also annotated). With other tools, read the 4 or 8 bytes at the address; never round or guess a constant.
- Compilers fold arithmetic: `x * 7` becomes `(x << 3) - x`, `x / 4` on signed ints becomes a shift with a rounding fix-up, division by other constants becomes a multiply-high. Restore the simple source operation.
- `0f` terms in vector arithmetic usually come from an inlined vector operator (see [calls.md](calls.md)).
- Conversions that need no instruction (narrowing a 64-bit value to a smaller integer return type, reinterpreting signedness) appear only in the declared types: `return (short)a;` can be a bare `ret`.

## Static data arrays

`RuntimeHelpers.InitializeArray(array, fieldHandle)` copies a blob from `<PrivateImplementationDetails>.__StaticArrayInitTypeSize=N <hash>`. dump.cs gives only the field and its size, not the bytes. Without a tool that extracts the blob from `global-metadata.dat`, write `new T[] { /* HOLE: N bytes of static data from <PrivateImplementationDetails>.<field> */ }`. Never guess values.

## Structs

- Copies of value types appear as paired loads/stores (`ldp`/`stp`, `movups`, `memcpy`): after mapping offsets, one struct assignment, not separate field writes.
- Struct-returning calls write through a hidden result pointer (see the calling-convention table in [evidence-asm.md](evidence-asm.md)).
- `Nullable<T>` holds `hasValue` and `value`; `HasValue` / `Value` / `GetValueOrDefault()` are often inlined into reads of those fields. `Value` on an empty nullable throws through a helper.
- Overlapping layouts (`[StructLayout(LayoutKind.Explicit)]`, such as `Color32` whose `rgba` overlaps `r, g, b, a`) are 4 bytes even if a generated header lays them out sequentially; trust dump.cs offsets.
