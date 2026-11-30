#!/usr/bin/env python3
"""Check restored C# against the native evidence it was restored from.

usage: reconcile.py RESTORED.cs EVIDENCE [EVIDENCE ...] [--inlined CALLEE_EVIDENCE ...]

EVIDENCE is text that names what the native code touches: il2cpp_asm.py output, or IDA /
Ghidra pseudo-C with Il2CppDumper names applied. Pass the method and every helper body
(lambdas, local functions, MoveNext) that the C# covers.
--inlined takes the bodies of callees whose code was inlined into the method and which the
C# writes as calls: what they touch is accounted for by those calls.

Reports, for the C# author to fix or explain:
  - managed methods the native code calls but the C# never mentions
  - string literals the native code loads but the C# lacks, and C# literals with no native source
  - types whose TypeInfo is used (allocation, cast, static access) but which the C# never names
Lowering that C# writes implicitly (foreach, await, lock, using, delegates, ...) is accepted.
A clean report is necessary, not sufficient: it cannot see conditions, order or arithmetic.
"""
import json
import re
import sys

# runtime and compiler plumbing that never appears as a call in source
IMPLICIT = {
    'MoveNext', 'get_Current', 'Reset', 'GetEnumerator', 'Dispose',            # foreach / iterators / using
    'GetAwaiter', 'get_IsCompleted', 'GetResult', 'AwaitUnsafeOnCompleted', 'AwaitOnCompleted',
    'SetResult', 'SetException', 'Start', 'Create', 'get_Task', 'SetStateMachine', 'OnCompleted',
    'Enter', 'Exit', 'ReliableEnter',                                          # lock
    'Invoke', '.ctor', '.cctor', 'Finalize',                                   # delegates / object creation
    'ComputeStringHash', 'op_Equality', 'op_Inequality', 'op_Implicit', 'op_Explicit',
    'op_Addition', 'op_Subtraction', 'op_Multiply', 'op_Division', 'op_UnaryNegation',
    'op_LessThan', 'op_GreaterThan', 'op_LessThanOrEqual', 'op_GreaterThanOrEqual',
    'Combine', 'Remove', 'CompareExchange',                                    # events
    'Concat', 'Format', 'get_Chars', 'get_Length', 'GetTypeFromHandle', 'InitializeArray',
    'get_HasValue', 'get_Value', 'GetValueOrDefault', 'Equals', 'GetHashCode', 'ToString',
}
IMPLICIT_TYPES = {'Object', 'String', 'Int32', 'Single', 'Boolean', 'Type', 'Action', 'Func', 'Exception',
                  'IDisposable', 'IEnumerator', 'IEnumerable', 'IAsyncStateMachine', 'Monitor'}


def short(member):
    """'Ns.Type<A>$$Method<B>' or 'Method$Ns.Type.Method<B>()' -> ('Type', 'Method')."""
    member = re.sub(r'\(\)$', '', member)
    if member.endswith(('..ctor', '..cctor')):
        return re.sub(r'<.*', '', member.rsplit('..', 1)[0]).split('.')[-1], '.' + member.rsplit('..', 1)[1]
    if '$$' in member:
        owner, name = member.split('$$', 1)
    else:
        owner, _, name = re.sub(r'<[^<>]*(?:<[^<>]*>[^<>]*)*>(?=\(|$)', '', member).rpartition('.')
    if not name.startswith(('<', '.')):
        name = re.sub(r'<.*$', '', name).split('.')[-1]       # generic arguments, explicit interface prefix
    owner = re.sub(r'<.*', '', owner).split('.')[-1]
    return owner, name


def evidence_items(text):
    calls, strings, types = {}, set(), set()
    for m in re.finditer(r'; (?:fn )?([\w.<>,\[\] `|]+\$\$[^\s;()]+)', text):
        calls.setdefault(short(m.group(1)), m.group(1))
    for m in re.finditer(r'Method\$([^\s;]+?\(\))', text):
        calls.setdefault(short(m.group(1)), 'Method$' + m.group(1))
    for m in re.finditer(r'string ("(?:[^"\\]|\\.)*")', text):
        strings.add(json.loads(m.group(1)))
    for m in re.finditer(r'\bStringLiteral_\d+\b[^\n]*?"((?:[^"\\]|\\.)*)"', text):   # pseudo-C with comments
        strings.add(m.group(1))
    for m in re.finditer(r'([\w.<>, `]+?)_TypeInfo\b', text):
        types.add(re.sub(r'<.*', '', m.group(1)).split('.')[-1].strip())
    return calls, strings, types


def csharp_literals(code):
    out = set()
    for m in re.finditer(r'@"((?:[^"]|"")*)"|"((?:[^"\\\n]|\\.)*)"', code):
        if m.group(1) is not None:
            out.add(m.group(1).replace('""', '"'))
        else:
            try:
                out.add(json.loads('"' + m.group(2).replace("\\'", "'") + '"'))
            except ValueError:
                out.add(m.group(2))
    return out


def mentioned(code, name):
    if name.startswith(('get_', 'set_')):
        name = name[4:]
    elif name.startswith(('add_', 'remove_')):
        name = name.split('_', 1)[1]
    if name.startswith('<'):                      # compiler-generated helper: lambda or local function
        local = re.match(r'<\w+>g__(\w+)\|', name)
        return bool(local and re.search(rf'\b{re.escape(local.group(1))}\b', code)) or '=>' in code or 'delegate' in code
    return re.search(rf'\b{re.escape(name)}\b', code) is not None


def main():
    args = sys.argv[1:]
    inlined = []
    if '--inlined' in args:
        i = args.index('--inlined')
        inlined, args = args[i + 1:], args[:i]
    if len(args) < 2:
        sys.exit(__doc__)

    def read(paths):
        text = ''
        for p in paths:
            with open(p, encoding='utf-8', errors='replace') as f:
                text += f.read() + '\n'
        return text
    with open(args[0], encoding='utf-8') as f:
        code = f.read()
    text = read(args[1:])
    calls, strings, types = evidence_items(text)
    in_calls, in_strings, in_types = evidence_items(read(inlined))
    # the restored methods' own types (class-init guards, statics of the same class) need no mention
    owners = {short(m)[0] for m in re.findall(r'^// ([\w.<>,`|]+\$\$\S+)$', text, re.M)}
    plain = re.sub(r'//[^\n]*|/\*.*?\*/', '', code, flags=re.S)
    missing_calls = sorted(full for (owner, name), full in calls.items()
                           if name not in IMPLICIT and (owner, name) not in in_calls and not mentioned(plain, name)
                           and not (name.startswith('<') and owner.startswith('<')))
    lits = csharp_literals(plain)
    missing_str = sorted(s for s in strings if s and s not in lits and s not in plain and s not in in_strings)
    invented = sorted(s for s in lits if s and s not in strings and s not in in_strings and not re.fullmatch(r'\{\d+\}', s))
    unnamed = sorted(t for t in types if t and t not in IMPLICIT_TYPES and t not in owners and t not in in_types
                     and not t.startswith('<') and '__' not in t and not re.search(rf'\b{re.escape(t)}\b', plain))
    report = [('native calls not reflected in the C# (if one belongs to a callee that was inlined, '
               'pass that callee\'s body with --inlined)', missing_calls),
              ('native string literals missing from the C#', [json.dumps(s, ensure_ascii=False) for s in missing_str]),
              ('C# string literals with no native source (invented?)', [json.dumps(s, ensure_ascii=False) for s in invented]),
              ('types used natively but never named in the C# (check casts, new, static access)', unnamed)]
    bad = False
    for title, items in report:
        if items:
            bad = True
            print(f'{title}:')
            for it in items:
                print(f'  {it}')
    if not bad:
        print('reconcile: every native call, string and type is accounted for')
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
