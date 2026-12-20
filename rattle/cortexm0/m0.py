#!/usr/bin/env python3
"""Build and check a Cortex-M0 firmware image for QEMU's micro:bit v1."""

from functools import partial
from pathlib import Path
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from embedded import firmware
from thumb import Thumb

RESET = 192
MAILBOX = 0x20000000
STACK_TOP = 0x20004000
VECTORS = struct.pack("<II", STACK_TOP, RESET + 1).ljust(RESET, b"\0")
QEMU = (
    "qemu-system-arm", "-M", "microbit", "-cpu", "cortex-m0",
    "-nographic", "-monitor", "none", "-serial", "none",
    "-semihosting-config", "enable=on,target=native",
)


def llvm(name):
    for suffix in ["", *[f"-{n}" for n in range(24, 13, -1)]]:
        if exe := shutil.which(name + suffix):
            return exe
    raise firmware.Error("install LLVM or put " + name + " on PATH")


def boot_input(value, size=1):
    if value is None:
        return []
    return ["-device", f"loader,addr={MAILBOX:#x},data={value},data-len={size}"]


def emulate(work, expected, value=None, size=1):
    proc = subprocess.run([
        *QEMU, *boot_input(value, size), "-kernel", work / "firmware.elf",
    ], timeout=10, capture_output=True, text=True)
    if proc.returncode != expected or proc.stderr:
        raise firmware.Error(f"QEMU: expected {expected}, got {proc.returncode}\n{proc.stderr[:500]}")


TARGET = firmware.Target(
    directory=HERE, library="RattleM0", name="Cortex-M0",
    machine=40, base=0, entry=RESET + 1, flags=0x05000000,
    vectors=VECTORS, unit="H", max_code=256 * 1024 - RESET,
    stack=STACK_TOP - MAILBOX - 16, alignment=8,
    objcopy=lambda: llvm("llvm-objcopy"), emulate=emulate, word_walker=Thumb,
)

antt = partial(firmware.antt, TARGET)
certificate = partial(firmware.certificate, TARGET)
elf32 = partial(firmware.elf32, TARGET)
project = partial(firmware.project, TARGET)


if __name__ == "__main__":
    firmware.main(TARGET, __doc__)
