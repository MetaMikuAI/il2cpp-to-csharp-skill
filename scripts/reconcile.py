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
A call that C# writes as a construct (foreach, await, lock, using, events, operators, string
concatenation, ...) is accepted only when that construct appears in the C#.
A clean report is necessary, not sufficient: it cannot see conditions, order or arithmetic.
"""
import json
import re
import sys

# (method names, owner type pattern or None for any, C# pattern that must appear or None)
CONSTRUCTS = [
    ({'GetEnumerator', 'MoveNext', 'get_Current', 'Reset', 'Dispose'}, None, r'\bforeach\b|\busing\b|\byield\b'),
    ({'GetAwaiter', 'get_IsCompleted', 'GetResult', 'OnCompleted', 'UnsafeOnCompleted'}, None, r'\bawait\b'),
    ({'Create', 'Start', 'SetResult', 'SetException', 'AwaitUnsafeOnCompleted', 'AwaitOnCompleted', 'get_Task',
      'SetStateMachine'}, r'Builder$', None),
    ({'Enter', 'Exit', 'ReliableEnter'}, r'^Monitor$', r'\block\b'),
    ({'Combine', 'Remove'}, r'^Delegate$', r'\bevent\b|\+=|-='),
    ({'CompareExchange'}, r'^Interlocked$', r'\bevent\b'),
    ({'Concat'}, r'^String$', r'\+|\$@?"|@\$"'),
    ({'Format'}, r'^String$', r'\$@?"|@\$"'),
    ({'ToString'}, None, r'\$@?"|@\$"|"\s*\+|\+\s*"'),      # value-type operands of concatenation
    ({'ComputeStringHash'}, None, r'\bswitch\b'),
    ({'get_Chars'}, r'^String$', r'\['),
    ({'op_Equality', 'op_Inequality'}, None, r'==|!=|\bis\b|\bswitch\b'),
    ({'op_Implicit', 'op_Explicit'}, None, None),           # conversions, including `if (unityObject)`
    ({'op_Addition'}, None, r'\+'),
    ({'op_Subtraction', 'op_UnaryNegation'}, None, r'-'),
    ({'op_Multiply'}, None, r'\*'),
    ({'op_Division'}, None, r'/'),
    ({'op_LessThan', 'op_GreaterThan', 'op_LessThanOrEqual', 'op_GreaterThanOrEqual'}, None, r'[<>]'),
    ({'Invoke'}, None, None),                               # delegate invocation d(x)
    ({'get_HasValue', 'get_Value', 'GetValueOrDefault', '.ctor'}, r'^Nullable$', None),
    ({'GetTypeFromHandle'}, r'^Type$', r'\btypeof\b'),
    ({'InitializeArray'}, r'^RuntimeHelpers$', r'\{'),
    ({'.cctor', 'Finalize'}, None, None),
]
DELEGATE_TYPES = {'Action', 'Func', 'Predicate', 'Comparison', 'Converter', 'UnityAction', 'EventHandler',
                  'AsyncCallback'}
IMPLICIT_TYPES = {'Object', 'String', 'Int32', 'Single', 'Boolean', 'Type', 'Exception', 'IDisposable',
                  'IEnumerator', 'IEnumerable', 'IAsyncStateMachine', 'Monitor'} | DELEGATE_TYPES

TOKENS = re.compile(r'(\$@"(?:[^"]|"")*"|@\$"(?:[^"]|"")*"|@"(?:[^"]|"")*"|\$"(?:[^"\\\n]|\\.)*"'
                    r'|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\')|//[^\n]*|/\*.*?\*/', re.S)
PLACEHOLDER = re.compile(r'\{\d+(?:,\s*-?\d+)?(?::[^{}]*)?\}')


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


def unescape(text, verbatim):
    if verbatim:
        return text.replace('""', '"')
    text = text.replace("\\'", "'").replace('\\0', '\\u0000').replace('\\a', '\\u0007').replace('\\v', '\\u000b')
    try:
        return json.loads('"' + text + '"')
    except ValueError:
        return text


def csharp_literals(code):
    """[(text, interpolated)] for every string literal; escaped braces of interpolated strings become \\x01/\\x02."""
    out = []
    for m in TOKENS.finditer(code):
        tok = m.group(1)
        if not tok or tok.startswith("'"):
            continue
        prefix = tok[:tok.index('"')]
        text = unescape(tok[len(prefix) + 1:-1], '@' in prefix)
        if '$' in prefix:
            out.append((text.replace('{{', '\x01').replace('}}', '\x02'), True))
        else:
            out.append((text, False))
    return out


def segments(interpolated):
    return [s.replace('\x01', '{').replace('\x02', '}') for s in re.split(r'\{[^{}]*\}', interpolated)]


def template_matches(native, interpolated):
    """A native format string ("{0} of {1}") written as an interpolated string with the same text around the holes."""
    if not PLACEHOLDER.search(native):
        return False
    parts = PLACEHOLDER.split(native.replace('{{', '\x01').replace('}}', '\x02'))
    return re.fullmatch(r'\{[^{}]*\}'.join(re.escape(p) for p in parts), interpolated) is not None


def mentioned(code, name):
    if name.startswith(('get_', 'set_')):
        name = name[4:]
    elif name.startswith(('add_', 'remove_')):
        name = name.split('_', 1)[1]
    if name.startswith('<'):                      # compiler-generated helper: lambda or local function
        local = re.match(r'<\w+>g__(\w+)\|', name)
        return bool(local and re.search(rf'\b{re.escape(local.group(1))}\b', code)) or '=>' in code or 'delegate' in code
    return re.search(rf'\b{re.escape(name)}\b', code) is not None


def accounted(owner, name, code):
    if owner.startswith('<'):
        return True                               # display classes, state machines, <>c
    if name == '.ctor':
        if owner == 'Object' or owner in DELEGATE_TYPES or owner.endswith(('Delegate', 'Handler', 'Callback')):
            return True
        if re.search(rf'\b{re.escape(owner)}\b|\bbase\s*\(|\bthis\s*\(|\bnew\s*\(', code):
            return True
    for names, owner_pat, construct in CONSTRUCTS:
        if name in names and (owner_pat is None or re.search(owner_pat, owner)) \
                and (construct is None or re.search(construct, code)):
            return True
    return mentioned(code, name)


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

    lits = csharp_literals(code)
    # code without comments, string contents blanked so that their text is not taken for names ($"" stays)
    bare = TOKENS.sub(lambda m: m.group(1)[:m.group(1).index('"')] + '""' if m.group(1) and '"' in m.group(1)
                      else ' ', code)

    missing_calls = sorted(full for (owner, name), full in calls.items()
                           if (owner, name) not in in_calls and not accounted(owner, name, bare))

    plain = {t for t, interp in lits if not interp}
    interp = [t for t, i in lits if i]
    pieces = {s for t in interp for s in segments(t)}
    native = strings | in_strings
    missing_str = sorted(s for s in strings
                         if s and s not in in_strings and s not in plain and s not in pieces
                         and not any(template_matches(s, t) for t in interp))
    invented = sorted({t for t in plain if t and t not in native} |
                      {t.replace('\x01', '{{').replace('\x02', '}}') for t in interp
                       if not any(template_matches(s, t) for s in native)
                       and any(p and p not in native for p in segments(t))})
    unnamed = sorted(t for t in types if t and t not in IMPLICIT_TYPES and t not in owners and t not in in_types
                     and not t.startswith('<') and '__' not in t and not re.search(rf'\b{re.escape(t)}\b', bare))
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
