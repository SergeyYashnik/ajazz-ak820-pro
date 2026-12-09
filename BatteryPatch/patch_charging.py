"""Patch 2 on top of the battery patch: the receiver's 0x20 battery reply also carries the charge state.

reply[3] = level (as before)
reply[4] = 1 while the charger's CHRG pin (P1.16) is low, i.e. charging, else 0
reply[5] = 0xC1, marks a firmware that fills [4]

The 0x20 branch at 0x6D60 calls a stub placed in the dead tail of the old 0x5C handler (0xC560..0xC589,
unreachable since patch 1). The stub uses only r0/r1, like the code it replaces; the enclosing function saved
LR at its entry (push {r3-r7, lr} at 0x689C), so the BL is safe. The checksum after 0x6E8E covers the frame."""
import hashlib
import pathlib
import struct
import sys

import capstone
import keystone

sys.stdout.reconfigure(encoding="utf-8")
src, dst = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
b = bytearray(src.read_bytes())
ks = keystone.Ks(keystone.KS_ARCH_ARM, keystone.KS_MODE_THUMB)
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)


def asm(code, addr):
    enc, _ = ks.asm(code, addr)
    return bytes(enc)


STUB = 0xC560
# Must still be the original 0x20 branch of the battery patch image.
expect = bytes.fromhex("53 48 00 78 53 49 c8 70 91 e0".replace(" ", ""))
assert b[0x6D60:0x6D6A] == expect, b[0x6D60:0x6D6A].hex(" ")
assert struct.unpack_from("<I", b, ((0x6D60 + 4) & ~3) + 0x14C)[0] == 0x20000161
assert struct.unpack_from("<I", b, ((0x6D64 + 4) & ~3) + 0x14C)[0] == 0x2000150D

stub = """
    ldr r0, lit_level
    ldrb r0, [r0]
    ldr r1, lit_reply
    strb r0, [r1, #3]
    ldr r0, lit_gpio1
    ldr r0, [r0]
    lsrs r0, r0, #16
    mvns r0, r0
    lsls r0, r0, #31
    lsrs r0, r0, #31
    strb r0, [r1, #4]
    movs r0, #0xC1
    strb r0, [r1, #5]
    bx lr
    .align 2
lit_level: .word 0x20000161
lit_reply: .word 0x2000150D
lit_gpio1: .word 0x40046000
"""
code = asm(stub, STUB)
assert len(code) <= 0xC58A - STUB, len(code)
b[STUB:STUB + len(code)] = code
call = asm(f"bl {STUB:#x}", 0x6D60) + asm("b 0x6e8e", 0x6D64)
pad = asm("nop; nop", 0x6D66)
site = call + pad
assert len(site) == 10, len(site)
b[0x6D60:0x6D6A] = site
dst.write_bytes(b)

print("call site:")
for i in md.disasm(bytes(b[0x6D58:0x6D6E]), 0x6D58):
    print(f"  {i.address:#07x}: {i.mnemonic:6s} {i.op_str}")
print(f"stub ({len(code)} bytes):")
for i in md.disasm(bytes(b[STUB:STUB + len(code)]), STUB):
    extra = ""
    if i.mnemonic == "ldr" and "[pc" in i.op_str:
        lit = ((i.address + 4) & ~3) + int(i.op_str.split("#")[1].rstrip("]"), 0)
        extra = f"   ; ={struct.unpack_from('<I', b, lit)[0]:#010x}"
    print(f"  {i.address:#07x}: {i.mnemonic:6s} {i.op_str}{extra}")
    if i.mnemonic == "bx":
        break
orig = src.read_bytes()
print("changed bytes:", sum(1 for x, y in zip(orig, b) if x != y))
sumv = 0
for k in range(0, len(b), 2):
    sumv = (sumv + (b[k] | (b[k + 1] << 8))) & 0xFFFF
print(f"flasher checksum {sumv:#06x}, sha256 {hashlib.sha256(b).hexdigest()}")
