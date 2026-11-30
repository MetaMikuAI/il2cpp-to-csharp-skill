# Writing the result

## What to return for each method

1. The C# member, with the declaration from dump.cs (modifiers, return type, parameter names, default values, generic parameters) and, when a stub was supplied, its attributes.
2. Holes: each `/* HOLE: ... */` in the code, listed again with what would resolve it (a helper body, `stringliteral.json`, a complete decompile, a static data blob).
3. Notes, one line each, only for decisions a reader could not see in the code: an inlined callee restored as a call, a shared (ICF) body, an enum mapping, a reconstructed local name that matters, a vector expression whose exact form is uncertain.
4. The `scripts/reconcile.py` result, or the reason it could not be run.

When several C# forms compile to the same native code (two `throw` statements or one with a conditional argument, a cast on each branch or on the merged value, `return` inside or after a `try` that cannot throw), write the form that mirrors the native structure most directly. That is not a hole and needs no note.

Return each requested method before starting the next. Lambdas, local functions and state-machine bodies belong inside the method they came from.

## Names

Types, members, parameters and fields come from the dump. Locals hoisted into a state machine keep their `<name>5__N` names. Other locals have no recorded names: choose plain descriptive names; that is not a hole. Compiler-generated names (`<>c`, `DisplayClass`, `<>4__this`, `<>8__1`) never appear in the result.

## Members

- **Properties.** A property whose accessors are compiler-generated (backing field `<Name>k__BackingField`, `[CompilerGenerated]` on the accessor in the stub) is an auto-property: write `get;` / `set;` and keep the accessor's access modifier. Otherwise write the body.
- **Events.** Default `add_` / `remove_` bodies (Combine/Remove with CompareExchange loop) are `public event T Name;`.
- **Constructors.** Base calls and field initializers come from the `.ctor` body (see [runtime.md](runtime.md)).
- **Empty or constant bodies** shared through identical code folding are written for the requested member's own return type: `return null;`, `return false;`, `{ }`.

## Attributes from a stub project

When the user supplied a stub project (exported from `DummyDll`), keep every metadata attribute (`[Token]`, `[Address]`, `[FieldOffset]`, `[CompilerGenerated]`, ...) on the element it belongs to. If converting a body into an auto-accessor moves an accessor, move its attributes with it. If an attribute cannot stay in a valid position, keep its data in a comment above the element.

When writing into such a project, mark every restored member with `// By <model name>`: after the semicolon of an auto-accessor (`get; // By <model name>`), and as the first line inside a body.

```csharp
public SomeType PropertyName
{
    [Token(Token = "0x6000001")]
    [Address(RVA = "0x636F60", Offset = "0x635960", VA = "0x180636F60")]
    [CompilerGenerated]
    get; // By <model name>
    [Token(Token = "0x6000002")]
    [Address(RVA = "0x6388D0", Offset = "0x6372D0", VA = "0x1806388D0")]
    set
    {
        // By <model name>
        _value = value;
        Changed?.Invoke(value);
    }
}
```

## Style

Write ordinary modern C#: `foreach`, `using`, `lock`, `?.`, `??`, interpolated strings, `var` where the type is obvious, expression lambdas. Do not write runtime calls (`il2cpp_*`), builders, awaiters, state fields, `MethodInfo` arguments or explicit boxing. Do not add comments explaining ordinary code.
