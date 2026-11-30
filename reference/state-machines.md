# Iterators, coroutines and async methods

The C# compiler turns these methods into a state-machine type `<Method>d__N` whose `MoveNext` holds the body. The method itself only creates the state machine. dump.cs marks the method with `[IteratorStateMachine(typeof(...))]` or `[AsyncStateMachine(typeof(...))]`.

## Fields of the state machine

| Field | Meaning |
|---|---|
| `<>1__state` | Current state: -1 running, -2 finished, 0.. resume points |
| `<>2__current` | Value of the last `yield return` (iterators) |
| `<>t__builder` | Async method builder (async) |
| `<>4__this` | The outer `this` |
| parameter names | Parameters; `<>3__name` holds the original for `IEnumerable` iterators |
| `<name>5__N` | A local that lives across a `yield`/`await`: the source name is preserved |
| `<>8__N` | A closure (display class) that lives across a `yield`/`await` |
| `<>u__N` | Saved awaiter (async) |
| `<>s__N`, `<>7__wrapN` | Compiler temporaries: spilled values, `foreach`/`using` resources, a caught exception kept for `await` in `catch` |
| `<>l__initialThreadId` | `IEnumerable` iterators only |

Locals that never cross a `yield`/`await` stay in registers and lose their names; name them from their use and say they are reconstructed.

States are numbered in the order the `yield return` / `await` expressions appear in the source text: iterators from 1, async methods from 0. Use this to place each resume point.

## Iterators and Unity coroutines

The creating method sets `<>1__state` to 0 (`IEnumerator`) or -2 plus the thread id (`IEnumerable`, which copies parameters again in `GetEnumerator`), stores `this` and the parameters, and returns the object. Restore it as the iterator method's signature; the body is `MoveNext`.

`MoveNext` dispatches on the state (a switch or compare chain), sets the state to -1, and continues at the resume point:

| Native | C# |
|---|---|
| `<>2__current = v; <>1__state = k; return true` | `yield return v;` (code at resume point k follows it) |
| `<>2__current = null; ...` | `yield return null;` |
| `return false` with state -1 | `yield break;` or the end of the method |
| Re-entering the same condition after resuming | a loop around the `yield` (`while (...) { ...; yield return null; }`) |
| `<>m__Finally1` methods and negative states below -2 | `try { ... } finally { ... }` that contains a `yield`; `Dispose()` runs the finally |

The state branches are continuation points, not a `switch` in the source. Static cached instructions (`UnityCoroutineExtension.HalfSecondDelay`, `new WaitForSeconds(x)`, another coroutine's return value) are the yielded values; preserve them as written.

## Async methods (Task, ValueTask, UniTask, UniTaskVoid)

The creating method initializes the builder (`AsyncTaskMethodBuilder.Create`, `AsyncUniTaskMethodBuilder`, ...), stores `this` and parameters, sets `<>1__state = -1`, calls `builder.Start(ref stateMachine)` and returns `builder.Task` (nothing for `void` / `UniTaskVoid`). In release builds the state machine is a struct on the caller's stack, so its fields are at struct offsets (no 0x10 header).

`MoveNext` has this shape:

```text
switch state: resume points
try:
    ...
    awaiter = <expr>.GetAwaiter()
    if !awaiter.IsCompleted:
        state = k; <>u__j = awaiter
        builder.AwaitUnsafeOnCompleted(ref awaiter, ref this); return
  resume k:
    awaiter = <>u__j; <>u__j = default; state = -1
    result = awaiter.GetResult()
    ...
catch (Exception e): state = -2; builder.SetException(e); return
state = -2; builder.SetResult(value)
```

Each `GetAwaiter` … `GetResult` pair is one `await <expr>`; `GetResult`'s value is the await's value. `SetResult(v)` is `return v;`. Remove the builder, the state field, awaiter saving and the outer catch that forwards to `SetException`. `IsCompleted` may appear inlined (for UniTask, an interface call on the task source's `GetStatus`).

`try`/`catch` written in the source shows up inside the outer catch-all. `await` inside a `catch` is lowered by storing the exception in a `<>s__N` field plus a flag, leaving the catch, and running the handler code afterwards: restore the `await` inside the `catch`.

## Before writing code

Build a table for every state machine:

```text
state | kind (yield/await) | value or awaited expression | result type | what runs on resume
```

Then write the method in source order, with the closures (`<>8__N`) declared where the display class is created and the hoisted locals (`<name>5__N`) under their own names. Fetch and restore every lambda, local function and nested state machine it creates.
