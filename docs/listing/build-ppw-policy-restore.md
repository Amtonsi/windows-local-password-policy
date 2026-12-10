# `build_ppw_policy_restore.py`

[К оглавлению листинга](../listing.md) · [К инструкции](../../README.md)

```python
#!/usr/bin/env python3
"""Сборка специализированного модуля восстановления точных интервалов Windows XP средствами GNU gcc/binutils.

Компилятор C формирует 32-разрядный машинный код x86. Компоновщик PE создаёт консольный
исполняемый файл Windows с версией подсистемы 5.1 без зависимости от CRT. Значения RVA импорта
заполняются после компоновки; базовые перемещения HIGHLOW для этих значений недопустимы.
"""
from pathlib import Path
import hashlib
import json
import struct
import subprocess

ROOT = Path(__file__).resolve().parent
BUILD = ROOT / 'native_restore_build'
OUTPUT = ROOT / 'output'
IMPORTS = ['ExitProcess', 'GetStdHandle', 'WriteFile', 'GetSystemDirectoryW',
           'LoadLibraryW', 'GetProcAddress', 'GetLastError', 'GetCommandLineW']
IMAGE_BASE = 0x400000


def run(args):
    result = subprocess.run([str(x) for x in args], capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError('Command failed: ' + str(args) + '\n' + result.stdout + result.stderr)
    if result.stderr.strip():
        raise RuntimeError('Unexpected build diagnostic: ' + result.stderr)
    return result.stdout


def pe_info(data):
    assert data[:2] == b'MZ'
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    assert data[pe:pe + 4] == b'PE\0\0'
    machine, count, _, _, _, optional_size, flags = struct.unpack_from('<HHIIIHH', data, pe + 4)
    opt = pe + 24
    assert machine == 0x14c and struct.unpack_from('<H', data, opt)[0] == 0x10b
    base = struct.unpack_from('<I', data, opt + 28)[0]
    sections = []
    for n in range(count):
        off = opt + optional_size + 40 * n
        name = data[off:off + 8].rstrip(b'\0').decode('ascii')
        virtual_size, rva, raw_size, raw = struct.unpack_from('<IIII', data, off + 8)
        sections.append((name, rva, virtual_size, raw, raw_size))
    return {'base': base, 'opt': opt, 'sections': sections, 'flags': flags}


def file_offset(info, rva):
    for name, start, virtual_size, raw, raw_size in info['sections']:
        if start <= rva < start + raw_size:
            return raw + rva - start
    raise ValueError('RVA outside file-backed sections: ' + hex(rva))


def checksum(data, skip):
    total = 0
    for i in range(0, len(data), 2):
        if skip <= i < skip + 4:
            continue
        value = data[i] | ((data[i + 1] if i + 1 < len(data) else 0) << 8)
        total += value
        total = (total & 0xffff) + (total >> 16)
    total = (total & 0xffff) + (total >> 16)
    return (total & 0xffff) + len(data)


def main():
    BUILD.mkdir(exist_ok=True)
    OUTPUT.mkdir(exist_ok=True)
    asm = ['.section .text,"ax"']
    for name in IMPORTS:
        asm += ['.globl ' + name, name + ':', ' jmp *__imp_' + name]
    asm += ['.section .idata$2,"aw"', '.globl ppw_import_descriptor',
            'ppw_import_descriptor:', '.long 0,0,0,0,0',
            '.section .idata$4,"aw"', '.globl ppw_import_ilt', 'ppw_import_ilt:']
    asm += ['.long 0'] * (len(IMPORTS) + 1)
    asm += ['.section .idata$5,"aw"', '.globl ppw_import_iat', 'ppw_import_iat:']
    for name in IMPORTS:
        asm += ['.globl __imp_' + name, '__imp_' + name + ':', '.long 0']
    asm += ['.long 0', '.section .idata$6,"aw"']
    for name in IMPORTS:
        asm += ['.balign 2', '.globl ppw_hint_' + name, 'ppw_hint_' + name + ':',
                '.short 0', '.asciz "' + name + '"']
    asm += ['.section .idata$7,"aw"', '.globl ppw_import_dll', 'ppw_import_dll:',
            '.asciz "KERNEL32.dll"']
    imports_source = BUILD / 'ppw_kernel32_imports.S'
    imports_source.write_text('\n'.join(asm) + '\n', encoding='ascii')
    c_obj, imports_obj = BUILD / 'ppw_policy_restore.o', BUILD / 'ppw_kernel32_imports.o'
    run(['gcc', '-m32', '-march=i386', '-std=c99', '-Os', '-Wall', '-Wextra', '-Werror',
         '-ffreestanding', '-fno-builtin', '-fno-pie', '-fno-pic',
         '-fno-stack-protector', '-fno-ident', '-fno-asynchronous-unwind-tables',
         '-fno-unwind-tables', '-mno-sse', '-mno-mmx', '-c',
         ROOT / 'ppw_policy_restore.c', '-o', c_obj])
    run(['as', '--32', imports_source, '-o', imports_obj])
    exe = OUTPUT / 'ppw_policy_restore_x86.exe'
    run(['ld', '-mi386pe', '--image-base', hex(IMAGE_BASE), '--subsystem', 'console:5.1',
         '--major-os-version', '5', '--minor-os-version', '1', '--no-insert-timestamp',
         '--entry', 'ppw_restore_entry', '--enable-reloc-section', '--nxcompat', '--dynamicbase',
         c_obj, imports_obj, '-o', exe])
    symbols = {}
    for line in run(['nm', '-n', exe]).splitlines():
        words = line.split()
        if len(words) == 3:
            try:
                symbols[words[2]] = int(words[0], 16)
            except ValueError:
                pass
    data = bytearray(exe.read_bytes())
    info = pe_info(data)
    assert info['base'] == IMAGE_BASE

    def rva(name):
        return symbols[name] - IMAGE_BASE

    desc = [rva('ppw_import_ilt'), 0, 0, rva('ppw_import_dll'), rva('ppw_import_iat')]
    struct.pack_into('<IIIII', data, file_offset(info, rva('ppw_import_descriptor')), *desc)
    hints = [rva('ppw_hint_' + name) for name in IMPORTS] + [0]
    for name in ['ppw_import_ilt', 'ppw_import_iat']:
        struct.pack_into('<' + 'I' * len(hints), data, file_offset(info, rva(name)), *hints)
    exe.write_bytes(data)
    run(['objcopy', '--strip-all', exe])
    data = bytearray(exe.read_bytes())
    info = pe_info(data)
    checksum_off = info['opt'] + 64
    struct.pack_into('<I', data, checksum_off, checksum(data, checksum_off))
    exe.write_bytes(data)

    # Структуры импорта содержат RVA, а операнды машинного кода — абсолютные
    # указатели. Базовые перемещения допускаются только для указателей.
    import_rva, import_size = struct.unpack_from('<II', data, info['opt'] + 104)
    reloc_rva, reloc_size = struct.unpack_from('<II', data, info['opt'] + 136)
    assert import_rva and import_size and reloc_rva and reloc_size
    off = file_offset(info, reloc_rva)
    end = off + reloc_size
    targets = []
    while off < end:
        page, size = struct.unpack_from('<II', data, off)
        assert size >= 8 and size % 4 == 0 and off + size <= end
        for pos in range(off + 8, off + size, 2):
            item = struct.unpack_from('<H', data, pos)[0]
            kind, delta = item >> 12, item & 0xfff
            if kind:
                assert kind == 3
                target = page + delta
                assert not import_rva <= target < import_rva + import_size
                targets.append(target)
        off += size
    dump = run(['objdump', '-p', exe])
    assert 'DLL Name: KERNEL32.dll' in dump
    assert dump.count('DLL Name:') == 1
    for name in IMPORTS:
        assert name in dump
    assert 'msvcrt' not in dump.lower()
    (BUILD / 'ppw_policy_restore_pe.txt').write_text(dump, encoding='utf-8')
    meta = {'file': exe.name, 'sha256': hashlib.sha256(data).hexdigest(),
            'bytes': len(data), 'machine': 'x86', 'format': 'PE32',
            'os_version': '5.1', 'subsystem_version': '5.1',
            'static_imports': {'KERNEL32.dll': IMPORTS},
            'purpose': 'exact local policy interval restoration or read-only access check',
            'entry': 'ppw_restore_entry',
            'crt_dependency': False, 'base_relocations': len(targets),
            'import_rvas_excluded_from_relocation': True,
            'real_windows_execution': False}
    (BUILD / 'ppw_policy_restore_build.json').write_text(json.dumps(meta, indent=2) + '\n')
    print(json.dumps(meta, indent=2))


if __name__ == '__main__':
    main()
```
