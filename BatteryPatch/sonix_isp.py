"""Minimal port of SonixFlasherC 3.1.0 (SonixQMK/SonixFlasherC, src/device.c, flash.c, hid_io.c,
main.c) to Python/hidapi, which opens the AK820 Pro's vendor collection (usage page 0xFF13,
interface 3) instead of the first HID interface.

  python sonix_isp.py info            HFD reboot into ISP, print chip info and checksum, return to user mode
  python sonix_isp.py flash IMAGE     HFD reboot, CS0, erase, program, verify, return to user mode
"""
import struct
import sys
import time

import hid

VID, PID = 0x0C45, 0x8009
REPORT = 64
CMD_BASE = 0x55AA
CMD_GET_FW_VERSION, CMD_SET_ENCRYPTION_ALGO, CMD_ENABLE_ERASE = 0x1, 0x3, 0x4
CMD_ENABLE_PROGRAM, CMD_GET_CHECKSUM, CMD_RETURN_USER_MODE = 0x5, 0x6, 0x7
CMD_ACK = 0xFAFAFAFA
HFD_REBOOT = struct.pack("<II", 0x5A8942AA, 0xCC6271FF)
SN32F290 = 5
CS_LEVELS = {0x0000: 0, 0xFFFF: 0, 0x5A5A: 1, 0xA5A5: 2, 0x55AA: 3}


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def checksum16(data):
    s = 0
    for i in range(0, len(data) - 1, 2):
        s = (s + (data[i] | (data[i + 1] << 8))) & 0xFFFF
    if len(data) % 2:
        s = (s + data[-1]) & 0xFFFF
    return s


def open_config():
    devs = [d for d in hid.enumerate(VID, PID) if d["usage_page"] == 0xFF13]
    if not devs:
        raise SystemExit("keyboard config interface 0C45:8009 / FF13 not found (is the USB cable in?)")
    d = hid.device()
    d.open_path(devs[0]["path"])
    log(f"opened {VID:04x}:{PID:04x} interface {devs[0]['interface_number']} usage page FF13")
    return d


def send(d, payload):
    buf = bytes([0]) + bytes(payload) + bytes(REPORT - len(payload))
    n = d.send_feature_report(buf)
    if n < 0:
        raise IOError("send_feature_report failed")


def recv(d, expected_cmd):
    for attempt in range(5):
        r = d.get_feature_report(0, REPORT + 1)
        if r and len(r) == REPORT + 1:
            data = bytes(r[1:])
            cmd, status = struct.unpack_from("<II", data, 0)
            if cmd != ((CMD_BASE << 8) | expected_cmd):
                raise IOError(f"unexpected reply {cmd:#010x} for command {expected_cmd:#x}: {data[:16].hex(' ')}")
            if status != CMD_ACK:
                raise IOError(f"status {status:#010x} for command {expected_cmd:#x}")
            return data
        time.sleep(0.1)
    raise IOError(f"no reply for command {expected_cmd:#x}")


def command(cmd, **fields):
    b = bytearray(REPORT)
    b[0] = cmd
    struct.pack_into("<H", b, 1, CMD_BASE)
    for off, (fmt, val) in fields.items():
        struct.pack_into(fmt, b, int(off[1:]), val)
    return b


def init_protocol(d):
    log("HFD reboot into ISP")
    for attempt in range(5):
        try:
            send(d, HFD_REBOOT)
            break
        except IOError:
            time.sleep(3)
    else:
        raise IOError("reboot command failed")
    time.sleep(1)
    send(d, command(CMD_GET_FW_VERSION, o4=("<H", 0)))
    r = recv(d, CMD_GET_FW_VERSION)
    family, chip, rev = r[8], r[9], r[11]
    cs = struct.unpack_from("<H", r, 14)[0]
    log(f"version reply: {r[:16].hex(' ')}")
    if family != 32 or chip != SN32F290:
        raise IOError(f"unexpected chip {family}.{chip}.{rev} (expected SN32F290 = 32.5)")
    if cs not in CS_LEVELS:
        raise IOError(f"unsupported code security value {cs:#06x}")
    log(f"chip SN32F29X, code security CS{CS_LEVELS[cs]} ({cs:#06x})")
    return CS_LEVELS[cs]


def get_checksum(d):
    send(d, command(CMD_GET_CHECKSUM))
    r = recv(d, CMD_GET_CHECKSUM)
    return struct.unpack_from("<H", r, 8)[0]


def user_mode(d):
    log("return to user mode")
    send(d, command(CMD_RETURN_USER_MODE))


def info():
    d = open_config()
    try:
        init_protocol(d)
        log(f"flash checksum: {get_checksum(d):#06x}")
    finally:
        user_mode(d)
        d.close()


def flash(path):
    image = open(path, "rb").read()
    if len(image) != 256 * 1024:
        raise SystemExit(f"image must be 262144 bytes, got {len(image)}")
    want = checksum16(image)
    log(f"image {path}: {len(image)} bytes, checksum {want:#06x}")
    d = open_config()
    cs = init_protocol(d)
    for i in range(5, 0, -1):
        log(f"starting flash in {i} s...")
        time.sleep(1)
    if cs != 0:
        log("set code security to CS0")
        send(d, command(CMD_SET_ENCRYPTION_ALGO, o4=("<H", 0), o6=("<H", 0xFFFF)))
        recv(d, CMD_SET_ENCRYPTION_ALGO)
        time.sleep(1)
    log("erase pages 0-256")
    send(d, command(CMD_ENABLE_ERASE, o4=("<H", 0), o8=("<H", 256)))
    r = recv(d, CMD_ENABLE_ERASE)
    if struct.unpack_from("<H", r, 8)[0] != 0x0000:
        raise IOError(f"erase checksum {struct.unpack_from('<H', r, 8)[0]:#06x} != 0x0000")
    time.sleep(1)
    blank = get_checksum(d)
    if blank != 0x0000:
        raise IOError(f"blank checksum {blank:#06x} != 0x0000")
    log("erased and verified blank")
    time.sleep(1)
    chunks = len(image) // REPORT
    send(d, command(CMD_ENABLE_PROGRAM, o4=("<I", 0), o8=("<I", chunks)))
    recv(d, CMD_ENABLE_PROGRAM)
    log(f"programming {chunks} chunks")
    for i in range(chunks):
        send(d, image[i * REPORT:(i + 1) * REPORT])
        if (i + 1) % 512 == 0:
            log(f"  {i + 1}/{chunks}")
    r = recv(d, CMD_ENABLE_PROGRAM)
    last = struct.unpack_from("<I", r, REPORT - 4)[0]
    if last != struct.unpack_from("<I", image, len(image) - 4)[0]:
        raise IOError(f"last chunk mismatch {last:#010x}")
    got = struct.unpack_from("<H", r, 8)[0]
    if got != want:
        raise IOError(f"program checksum {got:#06x} != {want:#06x}")
    time.sleep(1)
    final = get_checksum(d)
    if final != want:
        raise IOError(f"device checksum {final:#06x} != {want:#06x}")
    log(f"programmed and verified, checksum {final:#06x}")
    time.sleep(1)
    user_mode(d)
    d.close()
    log("=== FLASH COMPLETED ===")


if __name__ == "__main__":
    if sys.argv[1] == "info":
        info()
    elif sys.argv[1] == "flash":
        flash(sys.argv[2])
    else:
        raise SystemExit(__doc__)
