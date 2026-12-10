#!/usr/bin/env python3
"""
build-patched-v12.py - deterministic build of patch set v12.

    python build-patched-v12.py [base.exe] [out.exe]

Base:   winbox64.v3.43p11.exe (patch set v11,
        sha256 33a2e8061b589429fe25a49fec98a6ce2c75bbcef75aff96422b4f61d67144ba).
Output: winbox64.v3.43p12.exe (sha256
        5e22a729bdf0859a453d7aa557a80a266ddf1d7fc185f4d34cedd945ac4f356e,
        version stamp 3.43.104.6). File size unchanged; one 6B .text hook.

New in v12 (bgpr):

  * Routing -> BGP -> Sessions refreshes live. A jg 'map' container only
    polls when its descriptor carries autorefresh:<ms> (Interfaces:
    path:[20,0],autorefresh:1000); every other list waits for router
    notifications. The RouterOS 7 BGP Session map (path:[44,33], ro:1)
    has no autorefresh and the router does not notify on session
    state/counter changes, so the tab only updated on F5 or a tab switch.
    CMap::createContainer (0x484F08) now treats path [44,33] as
    autorefresh:1000 - the object map's own poll timer (setAutoRefresh,
    vt+0x170 = 0x40FC82) does the rest, exactly as for Interfaces: armed
    while the table window is open, removed when it closes. A jg that
    does carry autorefresh keeps its own interval.

Components (delta v11 -> v12):

  * step 1 - the hook @0x485051 (6B): mov edx,[rbx+0x154] ->
    call 0x65D000; nop.
  * step 2 - the cave @0x65D000 (45B, asm/bgp_session_refresh.s): the
    displaced load + the path == [44,33,-1] check -> edx = 1000. The
    zone 0x65C056-0x668000 is zero and unreferenced in v11 (the
    utf8_option data cells end at 0x65C055).
  * step 3 - version stamp 3.43.104.5 -> 3.43.104.6 (same-length,
    2 ANSI + 2 UTF-16 slots).

Asserts: base sha256; the original bytes of every zone/hook before each
patch; the result sha256 (byte-exact reproducibility).
"""
import hashlib
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

BASE_SHA256 = "33a2e8061b589429fe25a49fec98a6ce2c75bbcef75aff96422b4f61d67144ba"
TARGET_SHA  = "5e22a729bdf0859a453d7aa557a80a266ddf1d7fc185f4d34cedd945ac4f356e"

# --- PE offsets ---
TEXT_VA, TEXT_FILE = 0x401000, 0x400
WBOX_FILE, WBOX_VA = 0x22E600, 0x638000

HOOK_VA = 0x485051          # CMap::createContainer: mov edx,[rbx+0x154]
CAVE_VA = 0x65D000          # bgp_refresh
CAVE_LEN = 45


def tf(va):    # .text: VA -> file
    return va - TEXT_VA + TEXT_FILE

def wf(va):    # .wbox: VA -> file
    return WBOX_FILE + (va - WBOX_VA)


def die(m):
    print(f"FAIL: {m}")
    sys.exit(1)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def assemble(s_name, text_va):
    """as --64 -> ld -Ttext=<VA> -> objcopy -O binary -> bytes."""
    s_path = os.path.join(HERE, "asm", s_name)
    if not os.path.exists(s_path):
        die(f"cave source missing: {s_path}")
    with tempfile.TemporaryDirectory() as td:
        o = os.path.join(td, s_name.replace(".s", ".o"))
        e = o.replace(".o", ".elf")
        b = o.replace(".o", ".bin")
        for args in (["as", "--64", "-o", o, s_path],
                     ["ld", "-Ttext", hex(text_va), "-o", e, o],
                     ["objcopy", "-O", "binary", e, b]):
            r = subprocess.run(args, capture_output=True, text=True)
            if r.returncode:
                die(f"{s_name}: {args[0]}: {r.stderr[:300]}")
        return open(b, "rb").read()


def check(d, off, expect, what):
    cur = bytes(d[off:off + len(expect)])
    if cur != expect:
        die(f"{what}: bytes mismatch @0x{off:X}: {cur.hex()} != {expect.hex()}")
    print(f"  OK {what}: original @0x{off:X} confirmed")


def put(d, off, data, what):
    d[off:off + len(data)] = data
    print(f"  OK {what}: {len(data)}B embedded @0x{off:X}")


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "winbox64.v3.43p11.exe")
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "winbox64.v3.43p12.exe")

    d = bytearray(open(src, "rb").read())
    if sha(d) != BASE_SHA256:
        die(f"base is not the canon! sha256={sha(d)}")
    print(f"Input OK: {src} (patch set v11, {len(d)} bytes)")
    n0 = len(d)

    # ============ step 1: the hook in CMap::createContainer ============
    print("\n[1] BGP Sessions refresh (bgpr): hook:")
    # 0x485051: 8b 93 54 01 00 00 = mov edx,[rbx+0x154] (the map's
    # autorefresh interval) -> call bgp_refresh; nop. rax is dead here
    # and the flags are re-set by the test edx,edx at 0x48505E.
    hook = b"\xe8" + struct.pack("<i", CAVE_VA - (HOOK_VA + 5)) + b"\x90"
    check(d, tf(HOOK_VA), bytes.fromhex("8b9354010000"),
          "createContainer autorefresh load")
    put(d, tf(HOOK_VA), hook, f"hook @0x{HOOK_VA:X} -> call 0x{CAVE_VA:X}")

    # ============ step 2: the cave ============
    print("\n[2] BGP Sessions refresh (bgpr): cave:")
    cave = assemble("bgp_session_refresh.s", CAVE_VA)
    if len(cave) != CAVE_LEN:
        die(f"bgp_session_refresh: {len(cave)}B != {CAVE_LEN}B!")
    if any(d[wf(CAVE_VA):wf(CAVE_VA) + CAVE_LEN]):
        die(f"zone 0x{CAVE_VA:X} is not zero!")
    print(f"  OK zone 0x{CAVE_VA:X}: zero confirmed")
    put(d, wf(CAVE_VA), cave, "bgp_refresh cave (path [44,33] -> 1000 ms)")

    # ============ step 3: version 3.43.104.5 -> 3.43.104.6 ============
    print("\n[3] Version 3.43.104.6:")
    for off, old, new in [
        (0x1379B9, b"WinBox 3.43.104.5 (%s)", b"WinBox 3.43.104.6 (%s)"),
        (0x137FBC, b"WinBox 3.43.104.5",      b"WinBox 3.43.104.6"),
    ]:
        check(d, off, old, f"ANSI title @0x{off:X}")
        put(d, off, new + b"\x00", f"ANSI title -> '{new.decode()}'")
    u16_old = "3.43.104.5".encode("utf-16-le")
    u16_new = "3.43.104.6".encode("utf-16-le")
    for off in (0x21C568, 0x21C69A):
        check(d, off, u16_old, f"UTF-16 version @0x{off:X}")
        put(d, off, u16_new, "UTF-16 -> '3.43.104.6'")

    # ============ final ============
    if len(d) != n0:
        die("size changed!")
    out_sha = sha(d)
    if out_sha != TARGET_SHA:
        die(f"REPRODUCIBILITY BROKEN! expected {TARGET_SHA}, got {out_sha}")
    open(out, "wb").write(d)
    print(f"\nWrote: {out}")
    print(f"  size  : {len(d)}")
    print(f"  sha256: {out_sha}")


if __name__ == "__main__":
    main()
