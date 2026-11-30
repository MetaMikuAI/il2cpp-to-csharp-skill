# Lambdas, closures, local functions, LINQ

## Compiler-generated names

| Name | What it is | Restore as |
|---|---|---|
| `Outer.<>c` | Singleton class holding a type's non-capturing lambdas; `<>9` is its instance | nothing |
| `<>c.<>9__N_M` | Static field caching the delegate for lambda `b__N_M` | nothing |
| `<Method>b__N_M` | Lambda body (in `<>c` or a display class) | `x => ...` |
| `<>c__DisplayClassN_M` | Closure: one field per captured variable; `<>4__this` is the captured `this` | local variables of the outer method |
| `<Method>g__Name\|N_M` | Local function | `ReturnType Name(...) { ... }` inside the outer method |
| `CS$<>8__localsN` field | Link from an inner closure to an outer one | nested scopes |

`N` and `M` correlate helpers with their outer method; they say nothing about behaviour. Fetch every helper by its exact name or address.

## Non-capturing lambda

```text
d = <>c.<>9__N_M (static)
if d == null:
    d = new Func<T, bool>(<>c.<>9, MethodInfo of <>c.<Outer>b__N_M)
    <>c.<>9__N_M = d
call Enumerable.Where<T>(source, d, MethodInfo)
```

Restore `source.Where(x => <body of b__N_M>)`. The delegate type gives the parameter and return types; the body comes only from the helper's code (a `Func<T, bool>` says nothing about the condition).

## Capturing lambda

The outer method allocates the display class, then stores captured values into it. From that point every use of a captured variable in the outer method is a field access on the display class: that field is the variable. Delegates are created with the display instance as target. A lambda body reads `this.field` of the display class: replace each with the captured variable's name.

- `<>4__this` means the lambda uses the outer `this`.
- Captured variables that are only read before the closure is created are still parameters/locals; the copy into the display class is compiler work.
- Preserve every mutation of a captured variable, inside or outside the lambda; both sides see the same field.
- A display class allocated inside a loop gives each iteration its own variables (a `foreach` variable or a local declared in the loop body).

## Local functions

`g__Name|N_M` keeps the source name: restore a local function. One that captures variables but is never converted to a delegate receives the display class as a `ref` struct parameter instead of being an instance method on it. A local function returning `IEnumerator` / `IEnumerable` is an iterator with its own state machine (`<<Outer>g__Name|N_M>d`), see [state-machines.md](state-machines.md). Passing it as a callback is a method group: `Register(Name)`.

## LINQ

Follow the data flow from the source sequence to the terminal call, not the order of temporaries:

| Native call | C# |
|---|---|
| `Enumerable.Select/Where/SelectMany/OrderBy/...(source, delegate)` | `source.Select(x => ...)` etc. |
| `Enumerable.ToList/ToArray/ToDictionary(...)` | materialization; keep it |
| `Enumerable.First/FirstOrDefault/Single/Any/All/Count/Sum/Max/Aggregate(...)` | the same operator with its own lambda; do not substitute a cousin (`First` is not `FirstOrDefault`, `Aggregate` is not `Sum`) |
| `Enumerable.Except/Concat/Zip/Distinct(...)` | the same operator |

Extension-method syntax and query syntax compile the same way; use method syntax. A `foreach` over a LINQ result (enumerator loop plus `Dispose` in a finally) stays a `foreach`; do not fold the loop into a LINQ chain. LINQ inside a helper (lambda, local function, nested iterator) stays in that helper.

## Large methods with many helpers

List the helpers first (the folded metadata-init prologue or the decompiler's data references name them all), fetch each, and note its parameters, captures, result and side effects. Then write the outer method and place each lambda at its use. Inline a lambda at its single use site; keep named local functions as local functions.
