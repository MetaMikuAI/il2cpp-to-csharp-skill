#!/usr/bin/env python3
"""Annotated disassembly of one IL2CPP method, for restoring C# without IDA or Ghidra.

usage:
  il2cpp_asm.py BINARY SCRIPT_JSON SELECTOR [--dump dump.cs] [--header il2cpp.h] [--max 0x8000]

  BINARY       libil2cpp.so (ELF64: AArch64 or x86-64) or GameAssembly.dll (PE32+ x64)
  SCRIPT_JSON  Il2CppDumper script.json from the same build
  SELECTOR     exact method name ("Ns.Type$$Method"), a unique substring, or an RVA (0x...)
  --dump       Il2CppDumper dump.cs: adds the method's C# declaration and attributes, the
               declaring type's fields, and a C# declaration for every managed callee
  --header     Il2CppDumper il2cpp.h: Il2CppClass offsets (checked against the binary
               where possible) and vtable slot numbers on virtual calls
  --max        largest number of bytes to disassemble when the end is unknown

Annotations after ';':
  TypeInfo, Il2CppType, MethodInfo or string slot names (from script.json); managed callees;
  imports and exported il2cpp_* functions; float/double constants; decoded switch tables;
  'vtable slot N' on loads through a klass pointer. 'sub_XXXX' is an unnamed native function:
  the summary at the end shows its first instructions and, for throw helpers, the exception
  type it creates, so it can be identified.
  The lazy metadata-initialization prologue is folded into one line.

Dependency: capstone (pip install capstone). Everything else is the standard library.
"""
import bisect
import json
import re
import struct
import sys

try:
    import capstone
except ImportError:
    sys.exit('capstone is required: pip install capstone')


# ---------------------------------------------------------------- binary images
class Image:
    def __init__(self, path):
        with open(path, 'rb') as f:
            self.data = f.read()
        self.maps = []          # (rva, size, file offset)
        self.exports = {}       # rva -> exported il2cpp_* name
        self.imports = {}       # rva of pointer slot -> imported name
        self.plt = {}           # rva of PLT stub -> imported name
        self.ptr = {}           # rva of pointer slot -> target rva (relocations)
        self.pdata = None       # sorted [(begin, end, unwind info)] (PE)
        if self.data[:4] == b'\x7fELF':
            self.format = 'elf'
            self._elf()
        elif self.data[:2] == b'MZ':
            self.format = 'pe'
            self._pe()
        else:
            sys.exit('unsupported binary format (expected ELF or PE)')

    def read(self, rva, n):
        for a, size, off in self.maps:
            if a <= rva < a + size:
                n = min(n, a + size - rva)
                return self.data[off + rva - a: off + rva - a + n]
        return b''

    def u64(self, rva):
        b = self.read(rva, 8)
        return struct.unpack('<Q', b)[0] if len(b) == 8 else None

    def cs(self):
        if self.arch == 'arm64':
            md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        else:
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        return md

    def _elf(self):
        d = self.data
        if d[4] != 2 or d[5] != 1:
            sys.exit('only 64-bit little-endian ELF is supported')
        machine = struct.unpack_from('<H', d, 18)[0]
        if machine not in (183, 62):
            sys.exit(f'unsupported ELF machine {machine}')
        self.arch = 'arm64' if machine == 183 else 'x64'
        phoff, shoff = struct.unpack_from('<QQ', d, 32)
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from('<HHHHH', d, 54)
        for i in range(phnum):
            p_type, _, p_off, p_vaddr, _, p_filesz = struct.unpack_from('<IIQQQQ', d, phoff + i * phentsize)
            if p_type == 1:
                self.maps.append((p_vaddr, p_filesz, p_off))
        secs = []
        for i in range(shnum):
            name, typ, _, addr, off, size, link = struct.unpack_from('<IIQQQQI', d, shoff + i * shentsize)
            secs.append({'name': name, 'type': typ, 'addr': addr, 'off': off, 'size': size, 'link': link})

        def cstr(off):
            return d[off:d.index(b'\0', off)].decode('utf-8', 'replace')
        if secs:
            for s in secs:
                s['name'] = cstr(secs[shstrndx]['off'] + s['name'])
        by = {s['name']: s for s in secs}
        syms = []
        dynsym = by.get('.dynsym')
        if dynsym:
            strtab = secs[dynsym['link']]
            for i in range(dynsym['size'] // 24):
                st_name, _, _, _, st_value, _ = struct.unpack_from('<IBBHQQ', d, dynsym['off'] + i * 24)
                name = cstr(strtab['off'] + st_name)
                syms.append((name, st_value))
                if st_value and name.startswith('il2cpp_'):
                    self.exports[st_value] = name
        relative, jump_slot, glob_dat = (1027, 1026, 1025) if machine == 183 else (8, 7, 6)
        packed = False
        for s in secs:
            if s['type'] == 4:                                   # SHT_RELA
                for i in range(s['size'] // 24):
                    r_off, r_info, r_add = struct.unpack_from('<QQq', d, s['off'] + i * 24)
                    kind, si = r_info & 0xffffffff, r_info >> 32
                    if kind == relative:
                        self.ptr[r_off] = r_add
                    elif kind in (jump_slot, glob_dat) and si < len(syms):
                        self.imports[r_off] = syms[si][0]
                        if syms[si][1]:
                            self.ptr[r_off] = syms[si][1]
            elif s['type'] == 19:                                # SHT_RELR: addends stored in place
                where = 0
                for i in range(s['size'] // 8):
                    e = struct.unpack_from('<Q', d, s['off'] + i * 8)[0]
                    if e & 1 == 0:
                        self.ptr[e] = self.u64(e)
                        where = e + 8
                    else:
                        for bit in range(1, 64):
                            if e >> bit & 1:
                                a = where + (bit - 1) * 8
                                self.ptr[a] = self.u64(a)
                        where += 63 * 8
            elif s['type'] in (0x60000001, 0x60000002):          # Android packed relocations
                packed = True
        if packed:
            print('// warning: Android packed relocations are not decoded; some GOT entries stay unnamed')
        plt = by.get('.plt')
        if plt and self.imports:
            ins = list(self.cs().disasm(self.read(plt['addr'], plt['size']), plt['addr']))
            for k, i in enumerate(ins):
                slot = None
                if self.arch == 'arm64' and i.mnemonic == 'adrp' and k + 1 < len(ins) and ins[k + 1].mnemonic == 'ldr':
                    m = re.search(r'#0x([0-9a-f]+)\]', ins[k + 1].op_str)
                    if m:
                        slot = int(i.op_str.split('#')[1], 16) + int(m.group(1), 16)
                elif self.arch == 'x64' and i.mnemonic == 'jmp':
                    slot = rip_target(i)
                if slot in self.imports:
                    self.plt[i.address] = self.imports[slot]

    def _pe(self):
        d = self.data
        pe = struct.unpack_from('<I', d, 0x3c)[0]
        machine, nsec = struct.unpack_from('<HH', d, pe + 4)
        if machine != 0x8664:
            sys.exit('only x64 PE is supported')
        self.arch = 'x64'
        optsz = struct.unpack_from('<H', d, pe + 20)[0]
        opt = pe + 24
        if struct.unpack_from('<H', d, opt)[0] != 0x20b:
            sys.exit('expected a PE32+ image')
        ndirs = struct.unpack_from('<I', d, opt + 108)[0]
        dirs = [struct.unpack_from('<II', d, opt + 112 + 8 * i) for i in range(min(ndirs, 16))]
        for i in range(nsec):
            vsize, va, rawsize, rawoff = struct.unpack_from('<IIII', d, opt + optsz + 40 * i + 8)
            self.maps.append((va, min(vsize, rawsize) if vsize else rawsize, rawoff))

        def u32(rva):
            return struct.unpack('<I', self.read(rva, 4))[0]

        def cstr(rva):
            b = self.read(rva, 512)
            return b[:b.index(b'\0')].decode('ascii', 'replace')
        erva, esz = dirs[0]
        if esz:
            _, nnames, afun, anames, aord = struct.unpack('<IIIII', self.read(erva + 20, 20))
            for i in range(nnames):
                ordinal = struct.unpack('<H', self.read(aord + 2 * i, 2))[0]
                self.exports[u32(afun + 4 * ordinal)] = cstr(u32(anames + 4 * i))
        irva, isz = dirs[1]
        if isz:
            p = irva
            while True:
                oft, _, _, name, ft = struct.unpack('<IIIII', self.read(p, 20))
                if not ft:
                    break
                dll, q = cstr(name), oft or ft
                for k in range(65536):
                    v = struct.unpack('<Q', self.read(q + 8 * k, 8))[0]
                    if not v:
                        break
                    sym = f'#{v & 0xffff}' if v >> 63 else cstr((v & 0x7fffffff) + 2)
                    self.imports[ft + 8 * k] = f'{dll}!{sym}'
                p += 20
        prva, psz = dirs[3]
        if psz:
            self.pdata = sorted(struct.unpack('<III', self.read(prva + 12 * i, 12)) for i in range(psz // 12))

    def chained(self, entry):
        """A .pdata entry whose unwind info continues the previous function (UNW_FLAG_CHAININFO)."""
        b = self.read(entry[2] & ~1, 1)
        return bool(b) and b[0] >> 3 & 4 != 0


def rip_target(ins):
    m = re.search(r'\[rip ([+-]) 0x([0-9a-f]+)\]', ins.op_str)
    if not m:
        return None
    return ins.address + ins.size + (1 if m.group(1) == '+' else -1) * int(m.group(2), 16)


# ---------------------------------------------------------------- Il2CppDumper outputs
class Meta:
    def __init__(self, path):
        with open(path, encoding='utf-8') as f:
            d = json.load(f)
        self.methods = {}
        for m in d['ScriptMethod']:
            self.methods.setdefault(m['Address'], []).append(m)
        self.slots = {}
        for s in d.get('ScriptString', []):
            self.slots[s['Address']] = 'string ' + json.dumps(s['Value'], ensure_ascii=False)
        for s in d.get('ScriptMetadata', []):
            self.slots[s['Address']] = s['Name']
        for s in d.get('ScriptMetadataMethod', []):
            self.slots[s['Address']] = s['Name']
        self.starts = sorted(set(d.get('Addresses', [])) | set(self.methods))

    def name(self, rva):
        ms = self.methods.get(rva)
        if not ms:
            return None
        return ms[0]['Name'] + (f' (+{len(ms) - 1} identical-code aliases)' if len(ms) > 1 else '')


GENERIC_ARGS = re.compile(r'(?<=\w)<[^<>]*(?:<[^<>]*(?:<[^<>]*>[^<>]*)*>[^<>]*)*>')


def type_key(name):
    """'Ns.List<int>' and 'List<T>' -> 'Ns.List', 'List'; '<>c__DisplayClass5_0' and '<Run>d__3' stay as they are."""
    return GENERIC_ARGS.sub('', name)


class Dump:
    """dump.cs: declarations by RVA and field lists by type."""
    RVA = re.compile(r'^\t// RVA: 0x([0-9A-F]+) .*?(?:Slot: (\d+))?$')

    def __init__(self, path):
        with open(path, encoding='utf-8', errors='replace') as f:
            lines = f.read().split('\n')
        self.decl = {}          # rva -> [(type header, attributes, declaration)]
        self.types = {}         # simple type name (as printed) -> (header, [field lines])
        ns, header, fields, in_fields = '', None, None, False
        for i, line in enumerate(lines):
            if line.startswith('// Namespace: '):
                ns = line[14:]
            elif not line.startswith('\t') and re.search(r'\b(class|struct|interface|enum) ', line) and '//' in line:
                header = line.split(' // ')[0]
                fields = []
                m = re.search(r'\b(?:class|struct|interface|enum) (.+?)(?: : .*)?$', header)
                key = (ns + '.' if ns else '') + type_key(m.group(1).strip()) if m else None
                if key:
                    self.types.setdefault(key, (header, fields))
            elif line == '\t// Fields':
                in_fields = True
            elif in_fields and (not line.strip() or line.startswith('\t// ')):
                in_fields = False
            elif in_fields and fields is not None:
                fields.append(line.strip())
            if line.startswith('\t// RVA: 0x') and i + 1 < len(lines):
                m = self.RVA.match(line)
                if not m:
                    continue
                attrs, k = [], i - 1
                while k >= 0 and lines[k].startswith('\t['):
                    attrs.insert(0, lines[k].strip())
                    k -= 1
                text = lines[i + 1].strip().rstrip('{ }').strip()
                if m.group(2):
                    text += f'   // vtable slot {m.group(2)}'
                self.decl.setdefault(int(m.group(1), 16), []).append((header, attrs, text))

    def declaration(self, rva, managed_name):
        """The dump.cs declaration of this method among all methods sharing the address."""
        decls = self.decl.get(rva, [])
        owner, _, method = managed_name.partition('$$')
        owner = type_key(owner).split('.')[-1]
        method = type_key(method)
        for d in decls:
            header = type_key(d[0])
            if re.search(rf'[ .]{re.escape(owner)}(?: |$)', header) and re.search(rf'(?:^|[ .]){re.escape(method)}[(<]', d[2]):
                return d
        return decls[0] if len(decls) == 1 else None

    def type_of(self, managed_name):
        owner = type_key(managed_name.split('$$')[0])
        if owner in self.types:
            return self.types[owner]
        # nested types are printed as Outer.Inner under the outer type's namespace or an empty one
        for i in range(len(owner)):
            if owner[i] == '.' and owner[i + 1:] in self.types:
                return self.types[owner[i + 1:]]
        return None


# ---------------------------------------------------------------- Il2CppClass offsets
CLASS_FIELDS = ('element_class', 'parent', 'interfaceOffsets', 'static_fields', 'rgctx_data', 'typeHierarchy',
                'cctor_finished', 'cctor_finished_or_no_cctor', 'instance_size', 'flags', 'token',
                'vtable_count', 'interface_offsets_count', 'typeHierarchyDepth', 'rank', 'vtable')
SIZES = {'uint8_t': 1, 'int8_t': 1, 'bool': 1, 'char': 1, 'uint16_t': 2, 'int16_t': 2, 'Il2CppChar': 2,
         'uint32_t': 4, 'int32_t': 4, 'int': 4, 'unsigned int': 4, 'float': 4, 'uint64_t': 8, 'int64_t': 8,
         'double': 8, 'size_t': 8, 'uintptr_t': 8, 'intptr_t': 8}


def class_layout(header_path, img):
    """Il2CppClass offsets from il2cpp.h, corrected by exported accessors of this binary."""
    with open(header_path, encoding='utf-8', errors='replace') as f:
        text = f.read()
    structs = {m.group(1): m.group(2) for m in re.finditer(r'^struct (\w+)\n\{\n(.*?)^\};', text, re.S | re.M)}
    memo = {}

    def lay(name):
        if name in memo:
            return memo[name]
        body = re.sub(r'union\s*\{(.*?)\};', lambda m: m.group(1).strip().splitlines()[0] + '\n', structs[name], flags=re.S)
        off, align, rows = 0, 1, []
        for line in body.splitlines():
            m = re.match(r'\s*(?:const\s+)?([\w ]+?)\s*(\**)\s*(?:const\s+)?(\w+)(?:\[(\d+)\])?;', line)
            if not m:
                continue
            typ, stars, fname, count = m.group(1).strip(), m.group(2), m.group(3), int(m.group(4) or 1)
            if stars or typ.endswith('Pointer') or typ == 'InvokerMethod' or typ not in SIZES and typ not in structs:
                size = a = 8
            elif typ in SIZES:
                size = a = SIZES[typ]
            else:
                size, a, _ = lay(typ)
            off = (off + a - 1) // a * a
            rows.append((off, fname, typ))
            off += size * count
            align = max(align, a)
        memo[name] = ((off + align - 1) // align * align, align, rows)
        return memo[name]

    def flat(name, base=0):
        out = {}
        for off, fname, typ in lay(name)[2]:
            if typ in structs and re.match(r'_\d$', fname):
                out.update(flat(typ, base + off))
            else:
                out[fname] = base + off
        return out
    if 'Il2CppClass' not in structs:
        return None, 'Il2CppClass not found in header'
    offs = flat('Il2CppClass')
    # exported one-instruction accessors reveal the real offsets of a few late fields
    probes = {'il2cpp_class_get_rank': 'rank', 'il2cpp_class_get_flags': 'flags',
              'il2cpp_class_get_type_token': 'token', 'il2cpp_class_get_static_field_data': 'static_fields'}
    seen, drifts = [], set()
    by_name = {v: k for k, v in img.exports.items()}
    md = img.cs()
    for export, field in probes.items():
        if export not in by_name or field not in offs:
            continue
        ins = list(md.disasm(img.read(by_name[export], 8), by_name[export]))
        m = re.search(r'\[(?:x0|rcx|rdi), #?(0x[0-9a-f]+)\]|\[(?:rcx|rdi) \+ (0x[0-9a-f]+)\]', ins[0].op_str) if ins else None
        if not m or len(ins) < 2 or ins[1].mnemonic != 'ret':
            continue
        real = int(m.group(1) or m.group(2), 16)
        seen.append(f'{field}@0x{real:x}')
        if field != 'static_fields':
            drifts.add(real - offs[field])
    note = 'from il2cpp.h, '
    drift = drifts.pop() if len(drifts) == 1 else None
    if len(drifts) > 0:
        note += 'NOT reliable: exported accessors disagree with it in different ways (' + ', '.join(seen) + ')'
    elif drift:
        start = offs.get('instance_size', 0)
        for k in list(offs):
            if k != 'vtable' and offs[k] > start:
                offs[k] += drift
        end = max(v for k, v in offs.items() if k != 'vtable')
        offs['vtable'] = max(offs['vtable'], (end + 1 + 7) // 8 * 8)
        note += f'fields after instance_size shifted by {drift:+d} to match exported accessors ({", ".join(seen)})'
    elif seen:
        note += 'agrees with exported accessors (' + ', '.join(seen) + ')'
    else:
        note += 'NOT verified against the binary (no simple exported accessors)'
    return {k: v for k, v in offs.items() if k in CLASS_FIELDS}, note


# ---------------------------------------------------------------- registers
X64_ALIAS = {}
for _r in 'abcd':
    for _n in (f'e{_r}x', f'{_r}x', f'{_r}l', f'{_r}h'):
        X64_ALIAS[_n] = f'r{_r}x'
for _r in ('si', 'di', 'bp', 'sp'):
    for _n in ('e' + _r, _r, _r + 'l'):
        X64_ALIAS[_n] = 'r' + _r
VOLATILE = {'arm64': {f'x{i}' for i in range(19)},
            'pe': {'rax', 'rcx', 'rdx', 'r8', 'r9', 'r10', 'r11'},
            'elf': {'rax', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11'}}
ARM64_NO_WRITE = ('cmp', 'cmn', 'tst', 'fcmp', 'fcmpe', 'ccmp', 'ccmn', 'b', 'bl', 'br', 'blr', 'ret',
                  'cbz', 'cbnz', 'tbz', 'tbnz', 'prfm', 'nop', 'dmb', 'dsb', 'isb', 'brk', 'hint', 'msr')
X64_NO_WRITE = ('cmp', 'test', 'push', 'jmp', 'call', 'ret', 'nop', 'int3', 'ud2', 'bt', 'comiss', 'comisd',
                'ucomiss', 'ucomisd', 'vcomiss', 'vcomisd', 'vucomiss', 'vucomisd', 'ptest', 'vptest', 'leave')
X64_IMPLICIT = {'cdqe': ['rax'], 'cwde': ['rax'], 'cdq': ['rdx'], 'cqo': ['rdx'], 'cmpxchg': ['rax'], 'leave': ['rbp']}


def canon(reg, arch):
    """One name per general register: w8/x8 -> x8, eax/ax/al -> rax, r8d -> r8."""
    reg = reg.strip()
    if arch == 'arm64':
        m = re.match(r'^[xw](\d+)$', reg)
        return 'x' + m.group(1) if m else reg
    m = re.match(r'^(r\d+)[dwb]?$', reg)
    return m.group(1) if m else X64_ALIAS.get(reg, reg)


def operands(ops):
    """Split operands at top-level commas (not inside [...] or {...})."""
    out, depth, cur = [], 0, ''
    for c in ops:
        if c in '[{':
            depth += 1
        elif c in ']}':
            depth -= 1
        if c == ',' and depth == 0:
            out.append(cur.strip())
            cur = ''
        else:
            cur += c
    if cur.strip():
        out.append(cur.strip())
    return out


def written(ins, arch):
    """General registers an instruction writes (canonical names). Calls are handled separately."""
    m, ops = ins.mnemonic, operands(ins.op_str)
    out = []
    if arch == 'arm64':
        if m in ARM64_NO_WRITE or m.startswith('b.'):
            return []
        if m.startswith('st'):
            if re.match(r'st(l?x|l?ax)', m):            # store-exclusive writes its status register
                out.append(ops[0])
        elif m in ('ldp', 'ldpsw', 'ldnp', 'ldxp', 'ldaxp', 'casp', 'caspa', 'caspal', 'caspl') and len(ops) > 1:
            out += ops[:2]
        elif ops:
            out.append(ops[0])
        mem = next((o for o in ops if o.startswith('[')), None)
        if mem and (ins.op_str.endswith('!') or re.search(r'\], #', ins.op_str)):   # pre/post-index updates the base
            out.append(mem[1:].split(',')[0].split(']')[0])
    else:
        if m in X64_IMPLICIT:
            out += X64_IMPLICIT[m]
        if m in ('imul', 'mul', 'div', 'idiv') and len(ops) == 1:
            out += ['rax', 'rdx']
        elif m == 'xchg':
            out += ops
        elif m == 'pop':
            out += ops[:1]
        elif m not in X64_NO_WRITE and not m.startswith('j') and ops and 'ptr' not in ops[0]:
            out.append(ops[0])
        if m.startswith('rep'):                         # string instructions
            out += ['rdi', 'rsi', 'rcx']
    return [canon(r, arch) for r in out]


def intersect(states):
    """Facts that hold on every incoming path."""
    first, rest = states[0], states[1:]
    return tuple({k: v for k, v in d.items() if all(s[i].get(k, object()) == v for s in rest)}
                 for i, d in enumerate(first))


def branch_target(ins):
    """In-image target of a direct jump or branch (not a call), else None."""
    m = ins.mnemonic
    if not (m in ('b', 'cbz', 'cbnz', 'tbz', 'tbnz', 'jmp') or m.startswith('b.') or (m.startswith('j') and m != 'jmp')):
        return None
    t = ins.op_str.split(',')[-1].strip().lstrip('#')
    return int(t, 16) if t.startswith('0x') else None


def ends_block(ins):
    """No fall-through to the next instruction."""
    m = ins.mnemonic
    return m in ('b', 'br', 'ret', 'jmp', 'int3', 'ud2', 'brk', 'retaa', 'retab') or m.startswith('ret')


# ---------------------------------------------------------------- disassembly and annotation
X64_FLOAT = re.compile(r'^(v?(mov|add|sub|mul|div|min|max|sqrt|comi|ucomi|cvtss2|cvtsd2|cmp)\w*(ss|sd)|v?\w*ps|v?\w*pd)$')


class Annotator:
    def __init__(self, img, meta, dump, layout):
        self.img, self.meta, self.dump, self.layout = img, meta, dump, layout
        self.md = img.cs()
        self.helpers = {}           # rva -> call count (unnamed native functions)
        self.callees = {}           # rva -> managed name
        self.cache = {}

    def describe(self, a):
        if a is None:
            return None
        img, meta = self.img, self.meta
        if a in meta.slots:
            return meta.slots[a]
        target = img.ptr.get(a)
        if target in meta.slots:
            return meta.slots[target]
        if a in img.imports:
            return 'import ' + img.imports[a]
        if meta.name(a):
            return 'fn ' + meta.name(a)
        if target is not None and meta.name(target):
            return 'fn ' + meta.name(target)
        return None

    def callee(self, t):
        if t not in self.cache:
            self.cache[t] = self.name_callee(t)
        r = self.cache[t]
        if self.meta.name(t):
            self.callees[t] = r
        elif r.startswith('sub_') and '->' not in r:
            self.helpers[t] = self.helpers.get(t, 0) + 1
        return r

    def name_callee(self, t):
        img, meta = self.img, self.meta
        name = meta.name(t)
        if name:
            r = name
        elif t in img.plt:
            r = f'import {img.plt[t]}'
        elif t in img.exports:
            r = img.exports[t]
        else:
            r = f'sub_{t:x}'
            ins = list(self.md.disasm(img.read(t, 16), t))[:1]
            if ins and ins[0].mnemonic in ('b', 'jmp'):
                u = ins[0].op_str.lstrip('#')
                if u.startswith('0x') and int(u, 16) in img.exports:
                    r += ' -> ' + img.exports[int(u, 16)]
                elif rip_target(ins[0]) in img.imports:
                    r += ' -> import ' + img.imports[rip_target(ins[0])]
        return r

    def constant(self, a, kind):
        if kind == 's':
            b = self.img.read(a, 4)
            return f'float {struct.unpack("<f", b)[0]!r}' if len(b) == 4 else None
        if kind == 'd':
            b = self.img.read(a, 8)
            return f'double {struct.unpack("<d", b)[0]!r}' if len(b) == 8 else None
        b = self.img.read(a, 16)
        if len(b) == 16:
            return 'float4 (' + ', '.join(repr(x) for x in struct.unpack('<4f', b)) + ') = 0x' + b[::-1].hex()
        return None

    def vslot(self, off):
        if not self.layout or off < self.layout['vtable']:
            return None
        n, part = divmod(off - self.layout['vtable'], 16)
        return f'vtable slot {n}' + (' MethodInfo' if part == 8 else '')

    def run(self, start, end):
        img, arch = self.img, self.img.arch
        code = img.read(start, end - start)
        tables = self.find_tables(start, end, code)
        skip = sorted((t['addr'], t['addr'] + t['size']) for t in tables.values() if start <= t['addr'] < end)
        segments, s = [], start
        for a, b in skip:
            if a > s:
                segments.append((s, a))
            segments.append(('table', a, b))
            s = max(s, b)
        if s < end:
            segments.append((s, end))
        # where paths join: register facts survive a join only if every incoming path agrees
        insns = [list(self.md.disasm(img.read(g[0], g[1] - g[0]), g[0])) if g[0] != 'table' else None for g in segments]
        joins, loops = set(), set()
        for seg in insns:
            for ins in seg or []:
                t = branch_target(ins)
                targets = [t] if t is not None else []
                targets += [c for _, c in tables.get(ins.address, {}).get('cases', [])]
                for t in targets:
                    if start <= t < end:
                        joins.add(t)
                        if t <= ins.address:
                            loops.add(t)
        volatile = VOLATILE['arm64' if arch == 'arm64' else img.format]
        # loops: start from what holds on entry, then keep only what also holds on every back edge
        base = dict(self.helpers), dict(self.callees)
        back = {}
        for _ in range(8):
            self.helpers, self.callees = dict(base[0]), dict(base[1])
            out, back_out = self.walk(segments, insns, joins, loops, back, tables, start, end, volatile)
            if back_out == back:
                break
            back = back_out
        else:
            self.helpers, self.callees = dict(base[0]), dict(base[1])
            out, _ = self.walk(segments, insns, joins, loops, None, tables, start, end, volatile)
        return self.fold_init(out)

    def walk(self, segments, insns, joins, loops, back, tables, start, end, volatile):
        """One pass in address order. back: facts arriving over back edges (None: assume nothing at loop heads)."""
        out, pending, back_out, falls = [], {}, {}, True
        state = ({}, {}, {})                      # page/address, klass pointer, integer constant per register
        for seg, ins_list in zip(segments, insns):
            if seg[0] == 'table':
                out.append((seg[1], f'{seg[1]:8x}  .data   {seg[2] - seg[1]} bytes of switch table', None, None, '.data'))
                falls = False
                continue
            for ins in ins_list:
                a = ins.address
                if a in joins or not falls:
                    preds = pending.pop(a, []) + ([state] if falls else [])
                    if a in loops:
                        preds = preds + back.get(a, []) if back is not None and preds else []
                    state = intersect(preds) if preds else ({}, {}, {})
                self.mem = None
                note = self.note(ins, start, end, state, tables)
                out.append((a, f'{a:8x}  {ins.mnemonic:7} {ins.op_str}', note, self.mem, ins.mnemonic))
                if ins.mnemonic in ('bl', 'blr', 'call'):
                    for d in state:
                        for r in [r for r in d if r in volatile]:
                            del d[r]
                t = branch_target(ins)
                for t in ([t] if t is not None else []) + [c for _, c in tables.get(a, {}).get('cases', [])]:
                    if a < t < end:
                        pending.setdefault(t, []).append(tuple(dict(d) for d in state))
                    elif start <= t <= a:
                        back_out.setdefault(t, []).append(tuple(dict(d) for d in state))
                falls = not ends_block(ins) or self.veneer(ins) is not None
        return out, back_out

    def veneer(self, ins):
        """The linker's Cortex-A53 erratum 843419 fix moves one instruction out of line:
        'b X' where X holds that instruction followed by a branch back. Returns the moved instruction."""
        if self.img.arch != 'arm64' or ins.mnemonic != 'b' or not ins.op_str.startswith('#0x'):
            return None
        t = int(ins.op_str[1:], 16)
        pair = list(self.md.disasm(self.img.read(t, 8), t))
        if len(pair) == 2 and pair[1].mnemonic == 'b' and pair[1].op_str == f'#0x{ins.address + 4:x}':
            return pair[0]
        return None

    def note(self, ins, start, end, state, tables):
        """Annotation for one instruction; updates the register facts in state."""
        moved = self.veneer(ins)
        if moved is not None:
            inner = self.note(moved, start, end, state, {})
            return f'runs out-of-line copy of: {moved.mnemonic} {moved.op_str}' + (f'; {inner}' if inner else '')
        page, klass, imm = state
        arch = self.img.arch
        m, ops = ins.mnemonic, ins.op_str
        ops_list = operands(ops)
        notes, facts = [], {}
        if ins.address in tables:
            t = tables[ins.address]
            notes.append('switch: ' + ', '.join(f'{k}->{v:x}' for k, v in t['cases']))
        if arch == 'arm64':
            dst = canon(ops_list[0], arch) if ops_list else ''
            mem = re.match(r'\[(x\d+|sp)(?:, #(-?0x[0-9a-f]+|-?\d+))?\]$', ops_list[-1]) if ops_list else None
            base = mem and canon(mem.group(1), arch)
            off = int(mem.group(2) or '0', 0) if mem else 0
            if m == 'adrp':
                facts['page'] = (dst, int(ops.split('#')[1], 16))
            elif m == 'add' and len(ops_list) == 3 and canon(ops_list[1], arch) in page \
                    and re.match(r'#0x[0-9a-f]+$', ops_list[2]):
                addr = page[canon(ops_list[1], arch)] + int(ops_list[2][1:], 16)
                facts['page'] = (dst, addr)
                self.mem = addr
                notes.append(self.describe(addr) or f'&0x{addr:x}')
            elif mem and base in page and (m.startswith('ld') or m.startswith('st')):
                addr = page[base] + off
                self.mem = addr
                kind = ops_list[0][0] if m == 'ldr' and ops_list[0][0] in 'sdq' else None
                notes.append((self.constant(addr, kind) if kind else self.describe(addr)) or f'&0x{addr:x}')
            elif mem and base in klass and m in ('ldr', 'ldp') and off:
                v = self.vslot(off)
                if v:
                    notes.append(v + (' (+MethodInfo)' if m == 'ldp' else ''))
            if m == 'ldr' and mem and mem.group(2) is None and ops_list[0].startswith('x') \
                    and base != 'sp' and base not in page:
                facts['klass'] = (dst, base)          # x = *(y): the klass pointer if y is an object
            if m in ('mov', 'movz') and re.match(r'#(0x[0-9a-f]+|\d+)$', ops_list[-1]) and len(ops_list) == 2:
                facts['imm'] = (dst, int(ops_list[1][1:], 0))
            elif m == 'movk' and dst in imm:
                k = re.match(r'#(0x[0-9a-f]+|\d+)(?:, lsl #(\d+))?', ', '.join(ops_list[1:]))
                if k:
                    sh = int(k.group(2) or 0)
                    facts['imm'] = (dst, imm[dst] & ~(0xffff << sh) | int(k.group(1), 0) << sh)
            elif m == 'fmov' and len(ops_list) == 2 and re.match(r'[sd]\d+$', ops_list[0]) \
                    and canon(ops_list[1], arch) in imm:
                v = imm[canon(ops_list[1], arch)]
                notes.append(f'float {struct.unpack("<f", struct.pack("<I", v & 0xffffffff))[0]!r}'
                             if ops_list[0][0] == 's' else
                             f'double {struct.unpack("<d", struct.pack("<Q", v & (1 << 64) - 1))[0]!r}')
            if m in ('bl', 'b') and ops.startswith('#0x'):
                t = int(ops[1:], 16)
                if not start <= t < end:
                    notes.append(self.callee(t))
        else:
            a = rip_target(ins)
            self.mem = a
            if a is not None:
                if X64_FLOAT.match(m) and ('dword ptr' in ops or 'qword ptr' in ops or 'xmmword ptr' in ops):
                    kind = 's' if 'dword ptr' in ops else 'd' if 'qword ptr' in ops else 'x'
                    notes.append(self.constant(a, kind) or '')
                elif a == 0 and m == 'lea':
                    notes.append('image base')
                else:
                    notes.append(self.describe(a) or '')
            dst = canon(ops_list[0], arch) if ops_list else ''
            k = re.match(r'(\w+), qword ptr \[(\w+)\]$', ops)
            if m == 'mov' and k and canon(k.group(2), arch) not in ('rsp', 'rip'):
                facts['klass'] = (dst, canon(k.group(2), arch))
            v = re.search(r'qword ptr \[(\w+) \+ (0x[0-9a-f]+)\]', ops)
            if v and canon(v.group(1), arch) in klass and m in ('mov', 'call', 'jmp'):
                s = self.vslot(int(v.group(2), 16))
                if s:
                    notes.append(s)
            i = re.match(r'(\w+), (0x[0-9a-f]+|\d+)$', ops)
            if m in ('mov', 'movabs') and i:
                facts['imm'] = (dst, int(i.group(2), 0))
            elif m in ('movd', 'vmovd', 'movq', 'vmovq') and len(ops_list) == 2 and ops_list[0].startswith('xmm') \
                    and canon(ops_list[1], arch) in imm:
                val = imm[canon(ops_list[1], arch)]
                notes.append(f'float {struct.unpack("<f", struct.pack("<I", val & 0xffffffff))[0]!r}'
                             if m.endswith('d') else
                             f'double {struct.unpack("<d", struct.pack("<Q", val & (1 << 64) - 1))[0]!r}')
            if m in ('call', 'jmp') and ops.startswith('0x'):
                t = int(ops, 16)
                if not start <= t < end:
                    notes.append(self.callee(t))
        # every written register loses what was known, then the new facts are recorded
        for r in written(ins, arch):
            for d in state:
                d.pop(r, None)
        for kind, (r, val) in facts.items():
            {'page': page, 'klass': klass, 'imm': imm}[kind][r] = val
        notes = [n for n in notes if n]
        return '; '.join(notes) if notes else None

    def find_tables(self, start, end, code):
        """Switch jump tables: {address of the indirect branch: {addr, size, cases}}."""
        tables = {}
        arch = self.img.arch
        ins = list(self.md.disasm(code, start))
        if arch == 'x64':
            base_regs = set()
            for k, i in enumerate(ins):
                m = re.match(r'(\w+), dword ptr \[(\w+) \+ (\w+)\*4 \+ 0x([0-9a-f]+)\]', i.op_str)
                if i.mnemonic == 'mov' and m and canon(m.group(2), arch) in base_regs:
                    table = int(m.group(4), 16)
                    jmp = next((j for j in ins[k + 1:k + 4] if j.mnemonic == 'jmp'), None)
                    if jmp:
                        bmap = None
                        for j in ins[max(0, k - 4):k]:
                            b = re.match(r'\w+, byte ptr \[(\w+) \+ (\w+) \+ 0x([0-9a-f]+)\]', j.op_str)
                            if j.mnemonic == 'movzx' and b and canon(b.group(1), arch) in base_regs:
                                bmap = int(b.group(3), 16)
                        limit = None
                        for j in reversed(ins[max(0, k - 12):k]):
                            c = re.match(r'\w+, (0x[0-9a-f]+|\d+)$', j.op_str)
                            if j.mnemonic == 'cmp' and c:
                                limit = int(c.group(1), 0) + 1
                                break
                        if bmap is not None and limit:
                            idx = list(self.img.read(bmap, limit))
                            n = max(idx) + 1
                        elif limit:
                            n = limit
                        else:
                            n = 0
                            while n < 1024 and start <= struct.unpack('<I', self.img.read(table + 4 * n, 4))[0] < end:
                                n += 1
                        targets = [struct.unpack('<I', self.img.read(table + 4 * q, 4))[0] for q in range(n)]
                        cases = [(q, targets[x]) for q, x in enumerate(idx)] if bmap is not None and limit \
                            else list(enumerate(targets))
                        tables[jmp.address] = {'addr': table, 'size': 4 * n, 'cases': cases}
                        if bmap is not None and limit:
                            tables[-bmap] = {'addr': bmap, 'size': limit, 'cases': []}
                for r in written(i, arch):
                    base_regs.discard(r)
                if i.mnemonic == 'lea' and rip_target(i) == 0:
                    base_regs.add(canon(i.op_str.split(',')[0], arch))
        else:
            page, label, loads = {}, {}, {}
            before = []                             # register facts as they were before each instruction
            for k, i in enumerate(ins):
                before.append((dict(page), dict(label), dict(loads)))
                ops = i.op_str
                parts = operands(ops)
                dst = canon(parts[0], arch) if parts else ''
                new = {}
                if i.mnemonic == 'adrp':
                    new = {'page': int(ops.split('#')[1], 16)}
                elif i.mnemonic == 'add' and len(parts) == 3 and canon(parts[1], arch) in page \
                        and re.match(r'#0x[0-9a-f]+$', parts[2]):
                    new = {'page': page[canon(parts[1], arch)] + int(parts[2][1:], 16)}
                elif i.mnemonic == 'adr':
                    new = {'label': int(ops.split('#')[1], 16)}
                elif i.mnemonic in ('ldrb', 'ldrh', 'ldrsw', 'ldr') and re.match(r'([wx]\d+), \[(x\d+), (x\d+)', ops):
                    m = re.match(r'([wx]\d+), \[(x\d+), (x\d+)', ops)
                    if m.group(2) in page:
                        size = {'ldrb': 1, 'ldrh': 2}.get(i.mnemonic, 4)
                        new = {'load': (page[m.group(2)], size, i.mnemonic == 'ldrsw')}
                elif i.mnemonic == 'br':
                    reg = ops
                    j = next((j for j in range(k - 1, max(-1, k - 4), -1)
                              if ins[j].mnemonic == 'add' and ins[j].op_str.startswith(reg)), None)
                    add = ins[j] if j is not None else None
                    src = [canon(p, arch) for p in operands(add.op_str)[1:3]] if add else []
                    pg, lb, ld = before[j] if add else ({}, {}, {})
                    entry = next((p for p in src if p in ld), None)
                    basereg = next((p for p in src if p in lb or p in pg), None)
                    limit = None
                    for j in reversed(ins[max(0, k - 12):k]):
                        c = re.match(r'[wx]\d+, #(0x[0-9a-f]+|\d+)$', j.op_str)
                        if j.mnemonic == 'cmp' and c:
                            limit = int(c.group(1), 0) + 1
                            break
                    if entry and basereg and limit and limit <= 1024:
                        table, size, signed = ld[entry]
                        tbase = lb.get(basereg, pg.get(basereg))
                        shift = 2 if 'lsl #2' in add.op_str or size < 4 else 0
                        fmt = {1: 'B', 2: 'H', 4: 'i' if signed else 'I'}[size]
                        vals = struct.unpack('<' + fmt * limit, self.img.read(table, size * limit))
                        tables[i.address] = {'addr': table, 'size': size * limit,
                                             'cases': [(q, tbase + (v << shift)) for q, v in enumerate(vals)]}
                for r in written(i, arch):
                    page.pop(r, None)
                    label.pop(r, None)
                    loads.pop(r, None)
                if 'page' in new:
                    page[dst] = new['page']
                elif 'label' in new:
                    label[dst] = new['label']
                elif 'load' in new:
                    loads[dst] = new['load']
        return tables

    def fold_init(self, out):
        """Fold the lazy metadata-initialization prologue (flag test, slot inits, flag set) into one line."""
        flag_idx = next((i for i, o in enumerate(out[:40]) if o[3] is not None and
                         (o[4] == 'ldrb' or o[4] == 'cmp' and 'byte ptr' in o[1])), None)
        if flag_idx is None:
            return out
        flag = out[flag_idx][3]
        store = next((i for i in range(flag_idx + 1, min(len(out), flag_idx + 400))
                      if out[i][3] == flag and out[i][4] in ('mov', 'strb')), None)
        branch = next((i for i in range(flag_idx + 1, min(len(out), flag_idx + 10))
                       if out[i][4] in ('jne', 'tbnz', 'cbnz', 'b.ne')), None)
        if store is None or branch is None:
            return out
        body = out[branch + 1:store + 1]
        calls = {o[2] for o in body if o[4] in ('call', 'bl')}
        names = [o[2] for o in body if o[2] and o[4] not in ('call', 'bl') and not o[2].startswith('&')]
        if len(calls) != 1 or not names:
            return out
        line = (body[0][0], f'{body[0][0]:8x}  ...     [{len(body)} instructions: lazy metadata init via '
                f'{calls.pop()}, then flag set] ' + '; '.join(dict.fromkeys(names)), None, None, 'fold')
        return out[:branch + 1] + [line] + out[store + 1:]


PROLOGUE = re.compile(r'^(str x30, \[sp, #-|stp x\d+, x30, \[sp|stp x29, x30|paciasp|sub sp, sp)')


def trivial(img, md, t):
    """A leaf that returns within a few instructions (a small initializer), not worth following."""
    for i in list(md.disasm(img.read(t, 48), t))[:8]:
        if i.mnemonic in ('bl', 'b', 'call', 'jmp', 'br', 'blr'):
            return False
        if i.mnemonic == 'ret':
            return True
    return False


def chain_strings(img, md, t, depth=6, budget=24):
    """Names of exceptions a helper creates, found by following its first call down a few levels.
    Runtime throw helpers load the exception's namespace and name ("System", "NullReferenceException")."""
    for _ in range(depth):
        found, page, nxt = [], {}, None
        ins = list(md.disasm(img.read(t, budget * 8), t))[:budget]
        for k, i in enumerate(ins):
            ops, addr = i.op_str, None
            if img.arch == 'arm64':
                if i.mnemonic == 'adrp':
                    page[ops.split(',')[0]] = int(ops.split('#')[1], 16)
                m = re.match(r'(x\d+), (x\d+), #0x([0-9a-f]+)$', ops)
                if i.mnemonic == 'add' and m and m.group(2) in page:
                    addr = page[m.group(2)] + int(m.group(3), 16)
            elif i.mnemonic == 'lea':
                addr = rip_target(i)
            if addr:
                b = img.read(addr, 80).split(b'\0')[0]
                if len(b) >= 4 and all(32 <= c < 127 for c in b):
                    found.append(b.decode())
            if i.mnemonic in ('ret', 'br', 'int3') or i.mnemonic in ('b', 'jmp') and nxt is not None:
                break
            if i.mnemonic in ('bl', 'b', 'call', 'jmp') and ops.lstrip('#').startswith('0x'):
                target = int(ops.lstrip('#'), 16)
                if nxt is None and not trivial(img, md, target):
                    nxt = target
                after = ins[k + 1] if k + 1 < len(ins) else None
                # a call that never returns ends the function; the next bytes belong to another one
                if i.mnemonic in ('b', 'jmp') or after is None or after.mnemonic == 'int3' \
                        or PROLOGUE.match(f'{after.mnemonic} {after.op_str}'):
                    break
        names = [f for f in found if f.endswith('Exception')]
        if names:
            return names
        if nxt is None:
            return []
        t = nxt
    return []


# ---------------------------------------------------------------- driver
def bounds(img, meta, start, cap):
    if img.pdata:
        i = bisect.bisect_right(img.pdata, (start, 1 << 62, 0)) - 1
        if i >= 0 and img.pdata[i][0] <= start < img.pdata[i][1]:
            end = img.pdata[i][1]
            # an adjacent entry with chained unwind info continues the same function body
            while i + 1 < len(img.pdata) and img.pdata[i + 1][0] == end and img.chained(img.pdata[i + 1]):
                i += 1
                end = img.pdata[i][1]
            return end, '.pdata'
    i = bisect.bisect_right(meta.starts, start)
    end = meta.starts[i] if i < len(meta.starts) else start + cap
    if end - start > cap:
        return start + cap, f'next known method is further than 0x{cap:x}; output truncated'
    return end, 'up to the next known method'


def main():
    args = sys.argv[1:]
    opt = {}
    for k in ('--dump', '--header', '--max'):
        if k in args:
            i = args.index(k)
            opt[k] = args[i + 1]
            del args[i:i + 2]
    if len(args) != 3:
        sys.exit(__doc__)
    img, meta, sel = Image(args[0]), Meta(args[1]), args[2]
    chosen = None
    if sel.lower().startswith('0x'):
        start = int(sel, 16)
    else:
        exact = [a for a, ms in meta.methods.items() if any(m['Name'] == sel for m in ms)]
        hits = exact or [a for a, ms in meta.methods.items() if any(sel in m['Name'] for m in ms)]
        if len(hits) != 1:
            names = sorted(next(m['Name'] for m in meta.methods[a] if sel in m['Name']) for a in hits)
            sys.exit(f'{len(hits)} methods match {sel!r}' + (':\n  ' + '\n  '.join(names[:40]) if names else ''))
        start = hits[0]
        chosen = next((m for m in meta.methods[start] if m['Name'] == sel), None) or \
            next(m for m in meta.methods[start] if sel in m['Name'])
    dump = Dump(opt['--dump']) if '--dump' in opt else None
    layout, layout_note = class_layout(opt['--header'], img) if '--header' in opt else (None, None)
    end, how = bounds(img, meta, start, int(opt.get('--max', '0x8000'), 16))
    ann = Annotator(img, meta, dump, layout)
    lines = ann.run(start, end)

    ms = meta.methods.get(start, [])
    if chosen:
        ms = [chosen] + [m for m in ms if m is not chosen]
    print(f'// {img.arch}, rva 0x{start:x}-0x{end:x} ({how})')
    for m in ms[:3]:
        print(f'// {m["Name"]}\n//   {m["Signature"]}')
    if len(ms) > 3:
        print(f'// ... and {len(ms) - 3} more methods share this body (identical code folding)')
    if dump and ms:
        d = dump.declaration(start, ms[0]['Name'])
        if d:
            header, attrs, text = d
            print(f'// C#: {header}')
            for a in attrs:
                print(f'//       {a}')
            print(f'//       {text}')
        else:
            print(f'// C#: declaration of {ms[0]["Name"]} not identified among {len(dump.decl.get(start, []))} in dump.cs')
        t = dump.type_of(ms[0]['Name'])
        if t:
            print('// fields: ' + ('; '.join(t[1]) if t[1] else '(none)'))
    if layout:
        print('// Il2CppClass: ' + ', '.join(f'{k}@0x{v:x}' for k, v in sorted(layout.items(), key=lambda kv: kv[1]))
              + f'  [{layout_note}]')
    for _, text, note, _, _ in lines:
        print(text + (f'    ; {note}' if note else ''))
    if ann.helpers:
        print('// unnamed native functions called here (first instructions, one jump followed):')
        for t, n in sorted(ann.helpers.items(), key=lambda kv: -kv[1]):
            body = list(ann.md.disasm(img.read(t, 24), t))[:4]
            if body and body[0].mnemonic in ('b', 'jmp') and body[0].op_str.lstrip('#').startswith('0x'):
                u = int(body[0].op_str.lstrip('#'), 16)
                body = body[:1] + list(ann.md.disasm(img.read(u, 24), u))[:4]
            refs = chain_strings(img, ann.md, t)
            print(f'//   sub_{t:x} x{n}: ' + ' | '.join(f'{b.mnemonic} {b.op_str}'.strip() for b in body)
                  + (f'   [creates {", ".join(dict.fromkeys(refs))}]' if refs else ''))
    if dump and ann.callees:
        print('// managed callees (dump.cs):')
        for t, name in ann.callees.items():
            d = dump.declaration(t, meta.methods[t][0]['Name'])
            print(f'//   {name}')
            if d:
                print(f'//     {d[2]}')
            else:
                print(f'//     {meta.methods[t][0]["Signature"]}')


if __name__ == '__main__':
    main()
