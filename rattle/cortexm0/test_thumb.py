"""Compare AnTT instruction words with an independent ARMv6-M assembler."""
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

import m0
from embedded.firmware import antt_command

HERE = m0.HERE


def assemble(work, asm):
    code = ".syntax unified\n.thumb\n.text\n" + "\n".join(asm) + "\n"
    subprocess.run([m0.llvm("llvm-mc"), "-triple=thumbv6m-none-eabi", "-mcpu=cortex-m0",
                    "-filetype=obj", "-o", "test.o"], cwd=work, input=code, text=True, check=True)
    subprocess.run([m0.llvm("llvm-objcopy"), "-O", "binary", "-j", ".text", "test.o", "test.bin"],
                   cwd=work, check=True)
    return (work / "test.bin").read_bytes()


class ThumbTests(unittest.TestCase):
    def test_encodings(self):
        pairs = [
            ("movs r7,#255", "movs 7 255"), ("adds r4,#18", "adds 4 18"),
            ("subs r3,#255", "subs 3 255"), ("adds r7,r1,r5", "add 7 1 5"),
            ("subs r5,r3,r0", "sub 5 3 0"), ("lsls r1,r0,#31", "shift 0 1 0 31"),
            ("lsrs r2,r1,#12", "shift 1 2 1 12"), ("asrs r3,r2,#5", "shift 2 3 2 5"),
            ("mov r4,lr", "mov 4 14"), ("mov r1,r7", "mov 1 7"), ("bx r4", "bx 4"),
            ("bx lr", "bx 14"), ("mov r8,r6", "mov 8 6"), ("mov r6,r11", "mov 6 11"),
            ("cmp r6,#0", "cmp_imm 6 0"), ("str r4,[sp,#1020]", "sp_store 4 1020"),
            ("ldr r7,[sp,#4]", "sp_load 7 4"), ("add r0,sp,#1020", "sp_address 0 1020"),
            ("sub sp,#508", "reserve 508"), ("add sp,#504", "release 504"),
            ("bne #0", "skip_if 1 1"), ("bgt #2", "skip_if 12 2"),
        ]
        for op, name in enumerate(("sxth", "sxtb", "uxth", "uxtb")):
            pairs.append((f"{name} r2,r6", f"extend {op} 2 6"))
        for size, suffix in [(1, "b"), (2, "h"), (4, "")]:
            for load, name in enumerate(("str", "ldr")):
                for offset in [0, 31 * size]:
                    pairs.append((f"{name}{suffix} r5,[r6,#{offset}]", f"mem {size} {load} 5 6 {offset}"))
        for op, name in [(0, "ands"), (1, "eors"), (2, "lsls"), (3, "lsrs"), (4, "asrs"),
                         (9, "rsbs"), (10, "cmp"), (12, "orrs"), (13, "muls"), (15, "mvns")]:
            tail = {9: ",#0", 13: ",r4"}.get(op, "")
            pairs.append((f"{name} r4,r5{tail}", f"alu {op} 4 5"))
        for delta in [-2048, -8, -4, 0, 2, 2046]:
            pairs.append((f"b #{delta}", f"branch 4096 {4100 + delta}"))
        asm = [a for a, _ in pairs]
        expressions = ["[ " + ", ".join("T." + term for _, term in pairs) + " ]"]
        for delta in [-262140, -4096, -10, -4, 0, 4, 4096, 262140]:
            asm.append(f"bl #{delta}")
            expressions.append(f"T.bl 262144 {262148 + delta}")
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            words = [str(v) for v, in struct.iter_unpack("<H", assemble(work, asm))]
            (work / "src").mkdir()
            (work / "antt-project.json").write_text(json.dumps({
                "name": "ThumbTest", "native-extensions": ["nat"],
                "mounts": {"RattleM0": str(HERE), "std": str(HERE.parent / "antt/lib")},
            }))
            (work / "src/Lib.antt").write_text(
                "from Prim.Native.Nat use ℕ\nfrom std.List use List, [], ◌++◌, ◌∷◌\n"
                "from std.Path use refl, ◌≡◌\nuse RattleM0.Encode as T\n"
                "abbrev encoded : List ℕ\nencoded = " + " ++ ".join(expressions) + "\n"
                "pub matches : encoded ≡ [ " + ", ".join(words) + " ]\nmatches = refl\n")
            subprocess.run([antt_command(), "check", "--no-cache", "src"], cwd=work,
                           check=True, stdout=subprocess.DEVNULL)
