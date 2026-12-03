#!/usr/bin/env python3
"""把 PE 可执行文件的 Subsystem 从 CONSOLE(3) 改成 GUI(2)。

用于 GNU target 下 cargo 的 windows_subsystem 未生效的情况。
"""
import struct
import sys


def patch(path):
    d = bytearray(open(path, "rb").read())
    pe = struct.unpack_from("<I", d, 0x3c)[0]
    if d[pe:pe + 4] != b"PE\x00\x00":
        raise SystemExit("not a PE file")
    opt = pe + 4 + 20
    magic = struct.unpack_from("<H", d, opt)[0]
    # PE32: subsystem at +68, PE32+: also at +68
    sub_off = opt + 68
    old = struct.unpack_from("<H", d, sub_off)[0]
    print(f"Subsystem: {old} -> 2")
    struct.pack_into("<H", d, sub_off, 2)
    open(path, "wb").write(d)


if __name__ == "__main__":
    patch(sys.argv[1])
