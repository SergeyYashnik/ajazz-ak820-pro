"""Make a patched copy of the stock 1.13 image (nothing is flashed): in the module's 0x5C
battery handler, call the existing percent setter 0xC8D2 (which stores the level in 0x20000161,
the byte the receiver's 0x20 battery reply returns, and derives the 0..5 bars) instead of only
dividing by 20 into the bars."""
import hashlib
import pathlib
import struct
import sys

import capstone

sys.stdout.reconfigure(encoding="utf-8")
src = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])
b = bytearray(src.read_bytes())


def bl(at, target):
    off = target - (at + 4)
    assert -(1 << 22) <= off < (1 << 22) and off % 2 == 0
    imm = (off >> 1) & 0x3FFFFF
    hi = 0xF000 | ((imm >> 11) & 0x7FF)
    lo = 0xF800 | (imm & 0x7FF)
    return struct.pack("<HH", hi, lo)


def b_uncond(at, target):
    off = target - (at + 4)
    assert -2048 <= off < 2048 and off % 2 == 0
    return struct.pack("<H", 0xE000 | ((off >> 1) & 0x7FF))


# expected original bytes: movs r1,#0x14 ; bl 0x19178
assert b[0xC55A:0xC55C] == bytes.fromhex("1421"), b[0xC55A:0xC55C].hex()
assert b[0xC55C:0xC560] == bl(0xC55C, 0x19178), b[0xC55C:0xC560].hex()
patch = bl(0xC55A, 0xC8D2) + b_uncond(0xC55E, 0xC7D4)
b[0xC55A:0xC560] = patch
dst.write_bytes(b)

md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
for i in md.disasm(bytes(b[0xC54E:0xC562]), 0xC54E):
    print(f"  {i.address:#07x}: {i.mnemonic:6s} {i.op_str}")
diff = [i for i in range(len(b)) if b[i] != src.read_bytes()[i]]
print("changed bytes:", len(diff), "at", [hex(x) for x in diff])
print("sha256:", hashlib.sha256(b).hexdigest())
