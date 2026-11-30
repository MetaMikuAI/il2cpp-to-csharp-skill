# Step by step

A fixed procedure for one method. Do every step in order; write down each step's result before moving on.

## 1. Identify the method

- Find it in `script.json`: `python scripts/query_script_json.py --json-path script.json --contains Name`. Note its RVA and full name.
- Find its declaration in dump.cs (search for the RVA, for example `RVA: 0x4D2AE8`). Copy the signature and the attributes above it.
- If the attributes include `[IteratorStateMachine(typeof(X))]` or `[AsyncStateMachine(typeof(X))]`, the real body is `X$$MoveNext`. Read [state-machines.md](state-machines.md) now.

## 2. Get the evidence

- Get the complete body with your evidence source (IDA, Ghidra, `scripts/il2cpp_asm.py`, or the user's paste). Save it to a file.
- Check that it is complete: it must reach the function's end, and every branch target must be inside it or be another function. If not, stop and get the complete body.

## 3. List what the code touches

Make four lists from the evidence:

1. **Calls to managed methods** (names with `$$`).
2. **Strings** (`string "..."` annotations or `StringLiteral_N`; resolve each with [values.md](values.md)).
3. **Types** (`X_TypeInfo`): allocations, casts, static fields.
4. **Helpers**: compiler-generated methods named in the evidence (`b__`, `g__`, `DisplayClass`, `d__`). Get the complete body of each one.

Unnamed functions (`sub_…`, `FUN_…`): classify each with the table in [runtime.md](runtime.md). Write the classification next to it.

## 4. Mark the plumbing

Go through the body and mark these as "not source" (see [runtime.md](runtime.md)):

- the metadata-initialization block at the start;
- class-initialization guards before static access;
- null checks and bounds checks that lead to a helper that never returns;
- write barriers after reference stores;
- the builder/awaiter/state code of a state machine.

Everything that is left must appear in the C#.

## 5. Translate the rest

Work from the top of the method down:

- Each branch becomes an `if` with the same condition. Write the condition exactly as the code tests it; do not invert or simplify it until the whole method is done.
- Each loop becomes a loop with the same exit test.
- Each managed call becomes a call with its arguments in the same order. A `vtable slot N` call is the method with `Slot: N` (on its `// RVA:` line in dump.cs) in the receiver's declared type or its base types; interface calls and delegate invokes: [calls.md](calls.md).
- Each field read or write: find the field by offset in dump.cs.
- Each constant: copy it exactly. Map enum values through dump.cs.
- Code of another method that was inlined: restore the call ([calls.md](calls.md)).
- If you cannot tell what something is, write `/* HOLE: ... */` and continue.

## 6. Clean up

- Turn compiler shapes into C# constructs: `foreach`, `using`, `lock`, lambdas, `yield return`, `await` ([closures-linq.md](closures-linq.md), [state-machines.md](state-machines.md)).
- Merge string building into interpolated strings when the format is constant ([values.md](values.md)).
- Write the final member as described in [output.md](output.md).

## 7. Check

- Run `python scripts/reconcile.py restored.cs evidence.txt helper1.txt ...`. Add `--inlined callee.txt` with the body of each callee whose inlined code you restored as a call. For every reported item, either fix the C# or explain in a note why it is not a source-level call or string.
- Compare against the evidence once more: each `if` condition, each loop exit, the order of calls, and every constant.
- List the holes.
