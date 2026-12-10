#!/usr/bin/env python3
# analysis 模式兼容补丁：Dart 3.12.2 iOS 无压缩指针导致 CSREG_DART_HEAP 缺失。
# 在无压缩构建下给 CSREG_DART_HEAP 一个哑定义，让 CodeAnalyzer 编译通过。
# 非压缩 AOT 中不会出现解压指针指令，相关匹配分支自然不会命中。
import sys
root = sys.argv[1] if len(sys.argv) > 1 else 'blutter'
h = f'{root}/src/Disassembler_arm64.h'
s = open(h, encoding='utf-8').read()
old = '''#if defined(DART_COMPRESSED_POINTERS)
constexpr arm64_reg CSREG_DART_HEAP = ToCapstoneReg(dart::HEAP_BITS);
#endif'''
new = '''#if defined(DART_COMPRESSED_POINTERS)
constexpr arm64_reg CSREG_DART_HEAP = ToCapstoneReg(dart::HEAP_BITS);
#else
// iOS no-compressed-pointers: no heap base register. Use an invalid sentinel
// so decompress-pointer patterns never match (they don't exist in such AOT).
constexpr arm64_reg CSREG_DART_HEAP = ARM64_REG_INVALID;
#endif'''
if old in s:
    s = s.replace(old, new, 1)
    print('patched Disassembler_arm64.h: CSREG_DART_HEAP sentinel')
elif 'CSREG_DART_HEAP = ARM64_REG_INVALID' in s:
    print('already patched')
else:
    print('WARN: CSREG_DART_HEAP pattern not found')
    sys.exit(1)
open(h, 'w', encoding='utf-8').write(s)
print('done')
