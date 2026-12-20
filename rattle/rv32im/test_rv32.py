"""Run the real reference frontend, AnTT checker and QEMU, without a C compiler."""

from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest

import rv32


class FirmwareTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.source = self.work / "input.rt"
        self.out = self.work / "output"

    def build(self, source, *args, error=None):
        self.source.write_text(source, encoding="utf-8")
        result = subprocess.run(
            [sys.executable, rv32.HERE / "rv32.py", self.source, "-o", self.out, *args],
            text=True, capture_output=True, timeout=120,
        )
        self.assertEqual(result.returncode, 1 if error else 0, result.stdout + result.stderr)
        if error:
            self.assertIn(error, result.stderr)
        return result.stdout

    def check(self, source, expected):
        message = self.build(source, "--expect", str(expected), "--run")
        self.assertIn(f"MIR = model = QEMU = {expected};", message)
        stats = re.search(r"(\d+) bytes of stack, (\d+) instructions", message)
        return tuple(map(int, stats.groups()))

    def test_examples(self):
        for name, expected in [("gcd", 21), ("crc8", 0xF4)]:
            with self.subTest(name=name):
                peak, count = self.check((rv32.HERE / f"examples/{name}.rt").read_text(), expected)
                self.check_raw_boot(expected, peak, count)

    def check_raw_boot(self, expected, peak, count, word=None):
        # Bypass the ELF loader, one instruction per translation block. QEMU
        # may still retire parking jumps while the finisher shuts it down.
        cmd = [
            *rv32.QEMU, *rv32.boot_input(word, 4), "-accel", "tcg,one-insn-per-tb=on",
            "-device", "loader,file=firmware.bin,addr=0x80000000,force-raw=on,cpu-num=0",
            "-d", "cpu,nochain", "-D", "trace.log",
        ]
        proc = subprocess.run(cmd, cwd=self.out, capture_output=True, timeout=3)
        self.assertEqual(proc.returncode, expected, proc.stderr)
        trace = (self.out / "trace.log").read_text()
        pcs = [int(x, 16) for x in re.findall(r"^\s*pc\s+([a-f0-9]+)", trace, re.M)]
        sp = [int(x, 16) for x in re.findall(r"x2/sp\s+([a-f0-9]+)", trace)]
        self.assertEqual(pcs[0], rv32.BASE)
        raw = (self.out / "firmware.bin").read_bytes()
        # Stop at the boot stub's sw t0,0(t1), ignoring any parking jumps.
        stop = raw.index(struct.pack("<I", 0x00532023))
        self.assertEqual(pcs.index(rv32.BASE + stop) + 1, count)
        self.assertEqual(sp[count - 1], 0x80020000)
        self.assertTrue(all(x % 16 == 0 for x in sp[1:count]))
        self.assertEqual(0x80020000 - min(sp[1:count]), peak)

    def test_widths_control_flow_and_abi(self):
        cases = [
            ("fn main() -> u8 { ((!0usize) >> 31) as u8 }", 1),
            ("""fn pick(x: isize) -> u8 { match x { -1 => 1, _ => 0 } }
                fn main() -> u8 { let n: isize = -2147483648; pick(n >> 31) }""", 1),
            ("// ensures in a comment\nfn main() -> u8 { 0 }", 0),
            ("fn main() -> u8 { !0u8 }", 255),
            ("""fn tick() {}
                fn main() -> u8 {
                    tick();
                    let spec = 5i8;
                    if spec == 5 { return 25; }
                    0
                }""", 25),
            ("""fn rem(x: i32, y: i32) -> i32 { x / y + x % y }
                fn main() -> u8 {
                    if rem(-31, 4) == -10 && (-7i16 >> 1) == -4 { 178 } else { 1 }
                }""", 178),
            ("""fn pick(x: i8) -> u8 { match x { -128 => 100, -1 => 43, _ => 2 } }
                fn main() -> u8 { pick(-128) + pick(-1) + pick(4) }""", 145),
            ("""fn f(n: u32) -> u32 { if n < 2 { 1 } else { n * f(n - 1) } }
                fn main() -> u8 { (f(6) % 251) as u8 }""", 218),
            ("""fn sum(a:u8,b:u8,c:u8,d:u8,e:u8,f:u8,g:u8,h:u8) -> u8 { a+b+c+d+e+f+g+h }
                fn main() -> u8 { sum(1,2,3,4,5,6,7,8) }""", 36),
        ]
        for source, expected in cases:
            with self.subTest(source=source):
                self.check(source, expected)

    def test_rejections_do_not_publish(self):
        for expression in [
            "12 / 0", "1u8 << 8", "300u16 as u8", "let x: u8; x",
            "let x = 0xffffffffusize; (x + 1) as u8",
        ]:
            with self.subTest(expression=expression):
                self.build("fn main() -> u8 { " + expression + " }", error="MIR fault")
                self.assertFalse(self.out.exists())
        for source, error in [
            ("fn main() -> u8 { let x: usize = 0x100000000; (x & 255) as u8 }", "literal doesn't fit"),
            ("fn main() -> u8 { loop {} }", "no MIR run"),
            ("fn main() -> u8 { true + 1u8 }", "mismatched types"),
            ("fn main() -> usize { 0 }", "main isn't a fn"),
            ("fn main() -> u8 { 1u64 as u8 }", "wider than RV32"),
            ("fn main() -> u8 ensures { result ≡ 2 } { 1 }", "postcondition"),
            ("fn main() -> u8 { fn f() -> u8 ensures { result ≡ 2 } { 1 } f() }", "nested"),
            ("#[unknown] fn main() -> u8 { 1 }", "attributes"),
            ("static X: u8 = 1; fn main() -> u8 { X }", "plain functions"),
            ("fn main() -> u8 { unsafe { 1 } }", "unsafe"),
            ("fn main() -> u8 { prove! { impossible }; 1 }", "proofs"),
            ("""fn f(a:u8,b:u8,c:u8,d:u8,e:u8,f:u8,g:u8,h:u8,i:u8) -> u8 { a }
                fn main() -> u8 { f(1,2,3,4,5,6,7,8,9) }""", "eight arguments"),
        ]:
            with self.subTest(source=source):
                self.build(source, error=error)
                self.assertFalse(self.out.exists())

    def test_addressable_values_and_aggregate_calls(self):
        cases = [
            ("fn main() -> u8 { let x = 7u8; let y = &x; *y }", 7),
            ("fn main() -> u8 { let a = [1u8, 2, 3, 4]; a[0] + a[3] }", 5),
            ("fn main() -> u8 { let a = (1u8, 2u16); a.0 + a.1 as u8 }", 3),
            ("""struct Pair { a: u8, b: u32 }
                fn main() -> u8 { let p = Pair { a: 7, b: 42 }; p.a + p.b as u8 }""", 49),
            ("""fn make() -> [u8; 3] { [10, 20, 30] }
                fn sum(a: [u8; 3]) -> u8 { a[0] + a[1] + a[2] }
                fn main() -> u8 { sum(make()) }""", 60),
            ("""fn increment(x: &mut u8) { *x += 1; }
                fn main() -> u8 { let mut a = 9u8; increment(&mut a); a }""", 10),
            ("fn main() -> u8 { let a = [5u16; 3]; (a[0] + a[2]) as u8 }", 10),
            ("""enum E { A, B(u8) }
                fn main() -> u8 { let e = E::B(7); match e { E::A => 0, E::B(x) => x } }""", 7),
            ((rv32.HERE / "examples/array_sum.rt").read_text(), 16),
        ]
        for source, expected in cases:
            with self.subTest(source=source):
                peak, count = self.check(source, expected)
                self.check_raw_boot(expected, peak, count)

    def test_invalid_aggregate_memory_does_not_publish(self):
        for body in [
            "let a = [1u8, 2]; a[2]",
            "let a: [u8; 2]; a[0]",
            "let p = { let a = 3u8; &a }; *p",
        ]:
            with self.subTest(body=body):
                self.build("fn main() -> u8 { " + body + " }", error="MIR fault")
                self.assertFalse(self.out.exists())

    def test_closed_source_contracts(self):
        self.check("""#[total] fn main() -> u8
            ensures { result ≡ 7 }
            ensures { (result ≤ 7) × (result ≢ 0) }
            ensures { (result < 8) ⊎ (result ≡ 42) }
            { 7 }""", 7)
        proof = (self.out / "proof/src/Lib.antt").read_text()
        for theorem in ["contract", "satisfies", "execution", "safety", "termination"]:
            self.assertIn(f"pub {theorem} :", proof)
        self.check("fn main() -> u8 ensures { result ≡ 0x07 } { 7 }", 7)
        self.check("fn main() -> u8 ensures { result ≡ 0b111 } { 7 }", 7)
        self.check("fn main() -> u8 ensures { result ≡ 1_0 - 3 } { 7 }", 7)
        self.build("fn main() -> u8 ensures { result ≡ 8 } { 7 }", error="postcondition")

    def test_byte_source_contracts_cover_every_input(self):
        self.build("""#[total] fn main(x: u8) -> u8
            ensures { result ≡ bit_xor x (x / 2) }
            { x ^ (x >> 1) }""", "--input", "0", "--expect", "0", "--run")
        self.build("""fn main(x: u8) -> u8
            requires { x < 100 }
            ensures { result ≡ x }
            { if x < 100 { x } else { 0 } }""", "--input", "200", "--expect", "0", "--run")
        self.build("fn main(x: u8) -> u8 ensures { result ≡ 0 } { x }",
                   "--input", "0", error="postconditions")
        # A precondition is preserved; it never hides an unsafe execution.
        self.build("fn main(x: u8) -> u8 requires { x < 255 } { x + 1 }",
                   "--input", "0", error="input 255: MIR fault")

    def test_byte_aggregates_cover_every_input(self):
        source = """fn main(x: u8) -> u8
            ensures { (x < 8 → result ≡ x + 7) × (8 ≤ x → result ≡ 7) }
            {
                let a = [x, 7];
                if x < 8 { a[0] + a[1] } else { a[1] }
            }"""
        self.build(source, "--input", "7", "--expect", "14", "--run")
        original = (self.out / "firmware.elf").read_bytes()
        self.build(source, "--input", "255", "--expect", "7", "--run", "--verify")
        self.assertEqual(original, (self.out / "firmware.elf").read_bytes())
        self.build("fn main(x: u8) -> u8 { let a = [1u8, 2]; a[x as usize] }",
                   "--input", "0", error="input 2: MIR fault")

    def test_word_source_contracts_follow_every_path(self):
        self.build((rv32.HERE / "examples/clamp.rt").read_text(),
                   "--input32", "0xffffffff", "--expect", "255", "--run")
        self.build("""fn main(x: u32) -> u8
            requires { x < 128 }
            ensures { result ≡ x }
            { if x < 128 { x as u8 } else { 0 } }""",
                   "--input32", "255", "--expect", "0", "--run")
        self.build("""fn main(x: u32) -> u8
            ensures { result ≡ x / 2 ^ 24 }
            { (x >> 24) as u8 }""", "--input32", "0", "--expect", "0", "--run")
        self.build("""fn main(x: u32) -> u8
            ensures { result ≡ 0 }
            { if x < 128 { 0 } else { 1 } }""", "--input32", "0", error="contract")

    def test_word_references_across_calls_and_returns(self):
        cases = [
            ("""fn main(x: u32) -> u8 {
                let y = x >> 24; let p = &y; (*p) as u8
            }""", 137),
            ("""fn main(x: u32) -> u8 {
                let y = (x >> 24) as u8; let p = &y; *p
            }""", 137),
            ("""fn change(p: &mut u8) { *p = *p ^ 90; }
                fn main(x: u32) -> u8 {
                    let mut y = (x >> 24) as u8; change(&mut y); y
                }""", 211),
            ("""fn identity(p: &u32) -> &u32 { p }
                fn main(x: u32) -> u8 {
                    let y = x >> 24; (*identity(&y)) as u8
                }""", 137),
            ("""fn main(x: u32) -> u8 {
                let y = x >> 24; let p = &y;
                if *p == 0 { 0 } else { (*p) as u8 }
            }""", 137),
            ((rv32.HERE / "examples/borrowed_byte.rt").read_text(), 211),
        ]
        for source, expected in cases:
            with self.subTest(source=source):
                message = self.build(source, "--input32", "0x89abcdef", "--expect", str(expected), "--run")
                stats = re.search(r"(\d+) bytes of stack, (\d+) instructions", message)
                peak, count = map(int, stats.groups())
                self.check_raw_boot(expected, peak, count, 0x89abcdef)
                original = (self.out / "firmware.elf").read_bytes()
                self.build(source, "--input32", "0", "--verify", "--run")
                self.assertEqual(original, (self.out / "firmware.elf").read_bytes())

    def test_word_references_cannot_hide_dangling_memory(self):
        self.build("""fn leak(x: u32) -> &u32 { let y = x; &y }
            fn main(x: u32) -> u8 {
                if x == 0 { 42 } else { ((*leak(x)) & 255) as u8 }
            }""", "--input32", "0", "--expect", "42", error="AnTT check failed")
        self.assertFalse(self.out.exists())

    def test_word_aggregate_values_cover_every_input(self):
        cases = [
            "let bytes = [(input >> 24) as u8, 17u8]; bytes[0]",
            "let words = [input, 17u32]; (words[0] >> 24) as u8",
            "let pair = ((input >> 24) as u8, input); (pair.1 >> 24) as u8",
            "let nested = [[(input >> 24) as u8, 0], [0u8, 0]]; nested[0][0]",
            "let repeated = [[(input >> 24) as u8; 2]; 2]; repeated[1][1]",
        ]
        for body in cases:
            with self.subTest(body=body):
                source = "#[total] fn main(input: u32) -> u8 ensures { result ≡ input / 2 ^ 24 } { " + body + " }"
                self.build(source, "--input32", "0x89abcdef", "--expect", "137", "--run")
                self.build(source, "--input32", "0xffffffff", "--expect", "255", "--run", "--verify")

    def test_word_aggregate_calls_and_borrowed_elements(self):
        cases = [
            """fn make(byte: u8) -> [u8; 2] { [byte, 17u8] }
                fn pick(items: [u8; 2]) -> u8 { items[0] }
                fn main(input: u32) -> u8 { pick(make((input >> 24) as u8)) }""",
            """fn mutate(items: &mut [u8; 3], byte: u8) { items[1] = byte; }
                fn main(input: u32) -> u8 {
                    let mut items = [7u8; 3];
                    mutate(&mut items, (input >> 24) as u8); items[1]
                }""",
            """struct Packet { high: u8, low: u32 }
                fn make(input: u32) -> Packet { Packet { high: (input >> 24) as u8, low: input } }
                fn high(packet: Packet) -> u8 { (packet.low >> 24) as u8 }
                fn main(input: u32) -> u8 { high(make(input)) }""",
        ]
        for source in cases:
            with self.subTest(source=source):
                self.build(source, "--input32", "0x89abcdef", "--expect", "137", "--run")

    def test_word_aggregate_copies_with_shared_offsets(self):
        # The first element and its container start at the same address.
        # The populated variant has index one; its container only has zero.
        cases = [
            """enum E { Empty, Value(u8) }
                fn pick(xs: [E; 2]) -> u8 {
                    match &xs[0] { E::Empty => 0, E::Value(n) => *n }
                }
                fn main(input: u32) -> u8 {
                    let xs = [E::Value((input & 255) as u8), E::Empty]; pick(xs)
                }""",
            """enum E { Empty, Value(u8) }
                struct Wrap { item: E }
                fn pick(w: Wrap) -> u8 {
                    match &w.item { E::Empty => 0, E::Value(n) => *n }
                }
                fn main(input: u32) -> u8 {
                    let w = Wrap { item: E::Value((input & 255) as u8) }; pick(w)
                }""",
            """fn main(input: u32) -> u8 {
                let p = ((), (input & 255) as u8); let q = p; q.1
            }""",
            """fn main(input: u32) -> u8 {
                let p = ((input & 255) as u8, ()); let q = p; let x = &q.1; let t = *x; q.0
            }""",
        ]
        for source in cases:
            with self.subTest(source=source):
                self.build(source, "--input32", "0x89abcdef", "--expect", "239", "--run")

    def test_word_aggregate_examples_and_all_input_budgets(self):
        for name, expected in [("word_array_sum", 137), ("packet_bytes", 211), ("tagged_byte", 137)]:
            with self.subTest(name=name):
                source = (rv32.HERE / f"examples/{name}.rt").read_text()
                message = self.build(source, "--input32", "0x89abcdef", "--expect", str(expected), "--run")
                bounds = re.search(r"bounds: (\d+) stack bytes / (\d+) instructions", message)
                stack, instructions = map(int, bounds.groups())
                self.build(source, "--input32", "0", "--verify", "--run", "--max-stack", str(stack),
                           "--max-instructions", str(instructions))
                before = (self.out / "firmware.elf").read_bytes()
                self.build(source, "--input32", "0", "--max-stack", str(stack - 1), error="exceeds --max-stack")
                self.assertEqual((self.out / "firmware.elf").read_bytes(), before)
                self.build(source, "--input32", "0", "--max-instructions", str(instructions - 1), error="exceeds limit")
                self.assertEqual((self.out / "firmware.elf").read_bytes(), before)

    def test_word_aggregate_faults_cannot_hide_on_an_unselected_path(self):
        cases = [
            ("let a = [1u8, 2]; a[2]", "out of bounds"),
            ("let a: [u8; 2]; a[0]", "cannot construct a word proof"),
            ("let p = { let a = [3u8; 2]; &a }; p[0]", "AnTT check failed"),
            ("let a = [input, 0u32]; (a[0] >> 23) as u8", "cannot prove u8 cast"),
        ]
        for body, error in cases:
            with self.subTest(body=body):
                source = "fn main(input: u32) -> u8 { if input == 0 { 0 } else { " + body + " } }"
                self.build(source, "--input32", "0", error=error)
                self.assertFalse(self.out.exists())

    def test_word_aggregate_kernel_checks_field_offsets(self):
        source = "fn main(input: u32) -> u8 { let a = [(input >> 24) as u8, 17u8]; a[0] }"
        self.build(source, "--input32", "0x89abcdef", "--expect", "137")
        proof = self.out / "proof/src/Lib.antt"
        text = proof.read_text()
        altered = text.replace("offset = 1; cell =", "offset = 0; cell =", 1)
        self.assertNotEqual(text, altered)
        proof.write_text(altered)
        with self.assertRaises(rv32.Error):
            rv32.antt(self.out / "proof", "check", rv32.MODULE, cold=True)

    def test_word_halfword_operations(self):
        cases = [
            ("(h >> 8) as u8", 137),
            ("(!h >> 8) as u8", 118),
            ("((h << 1) >> 8) as u8", 19),
            ("((h & 127) + 7) as u8", 50),
            ("(((h >> 8) * 2) / 3) as u8", 91),
            ("((h >> 8) % 17) as u8", 1),
            ("((h ^ 65535) >> 8) as u8", 118),
            ("((h | 255) >> 8) as u8", 137),
            ("(h >= 32768) as u8", 1),
            ("let bit = (h >= 32768) as u16; bit as u8", 1),
            ("(h >= 32768) as u32 as u8", 1),
            ("(h >= 32768) as usize as u8", 1),
        ]
        for body, expected in cases:
            with self.subTest(body=body):
                source = "fn main(input: u32) -> u8 { let h = (input >> 16) as u16; " + body + " }"
                self.build(source, "--input32", "0x89abcdef", "--expect", str(expected), "--run")
        self.build("""fn main(input: u32) -> u8 {
            let byte = (input >> 24) as u8;
            let half = byte as u16;
            (half as u32) as u8
        }""", "--input32", "0x89abcdef", "--expect", "137", "--run")

    def test_word_halfword_aggregate_copies_and_returns(self):
        cases = [
            ("""struct Pair { high: u16, low: u16 }
                fn make(input: u32) -> Pair {
                    Pair { high: (input >> 16) as u16, low: (input & 65535) as u16 }
                }
                fn join(pair: Pair) -> u16 { pair.high ^ pair.low }
                fn main(input: u32) -> u8 {
                    let original = make(input);
                    let copied = original;
                    (join(copied) >> 8) as u8
                }""", 68),
            ("""fn identity(words: [u16; 2]) -> [u16; 2] { words }
                fn main(input: u32) -> u8 {
                    let words = identity([(input >> 16) as u16; 2]);
                    (words[1] >> 8) as u8
                }""", 137),
            ("""fn read(half: &u16) -> u16 { *half }
                fn main(input: u32) -> u8 {
                    let half = (input >> 16) as u16;
                    (read(&half) >> 8) as u8
                }""", 137),
        ]
        for source, expected in cases:
            with self.subTest(source=source):
                message = self.build(source, "--input32", "0x89abcdef", "--expect", str(expected), "--run")
                stats = re.search(r"(\d+) bytes of stack, (\d+) instructions", message)
                self.check_raw_boot(expected, *map(int, stats.groups()), 0x89abcdef)

    def test_word_halfword_faults_cover_unselected_inputs(self):
        cases = [
            ("let h = input as u16; (h >> 8) as u8", "cannot prove u16 cast"),
            ("let h = (input >> 16) as u16; ((h + 1) >> 8) as u8", "u16 plus without overflow"),
            ("let h = (input >> 16) as u16; ((h - 1) >> 8) as u8", "without underflow"),
            ("let h = (input >> 16) as u16; ((h << 16) >> 8) as u8", "halfword shift count"),
            ("let h = (input >> 16) as u16; ((h / 0) >> 8) as u8", "positive divisor"),
        ]
        for body, error in cases:
            with self.subTest(body=body):
                source = "fn main(input: u32) -> u8 { if input == 0 { 0 } else { " + body + " } }"
                self.build(source, "--input32", "0", error=error)
                self.assertFalse(self.out.exists())

    def test_word_halfword_packet_preserves_neighbours(self):
        source = (rv32.HERE / "examples/halfword_packet.rt").read_text()
        message = self.build(source, "--input32", "0x89abcdef", "--expect", "187", "--run")
        stats = re.search(r"(\d+) bytes of stack, (\d+) instructions", message)
        self.check_raw_boot(187, *map(int, stats.groups()), 0x89abcdef)
        before = (self.out / "firmware.elf").read_bytes()
        bounds = re.search(r"bounds: (\d+) stack bytes / (\d+) instructions", message)
        stack, instructions = map(int, bounds.groups())
        for word in [0, 0xffffffff, 0xff000000, 0x01000200, 0x80008000]:
            expected = (255 - (word >> 24)) ^ ((word >> 8) & 255)
            self.build(source, "--input32", str(word), "--expect", str(expected), "--verify", "--run")
            self.assertEqual(before, (self.out / "firmware.elf").read_bytes())
        self.build(source, "--input32", "0xff000000", "--max-instructions", str(instructions - 1),
                   error="exceeds limit")
        self.assertEqual(before, (self.out / "firmware.elf").read_bytes())
        self.build(source, "--input32", "0xff000000", "--max-stack", str(stack - 1),
                   error="exceeds --max-stack")
        self.assertEqual(before, (self.out / "firmware.elf").read_bytes())

    def test_word_input_derived_indices(self):
        cases = [
            ("""fn main(input: u32) -> u8 {
                let bytes = [10u8, 20, 30, 40]; bytes[(input & 3) as usize]
            }""", 40),
            ("""fn main(input: u32) -> u8 {
                let bytes = [10u8, 20, 30, 40]; let index = (input & 3) as u8;
                bytes[index as usize]
            }""", 40),
            ("""fn main(input: u32) -> u8 {
                let bytes = [20u8, 40]; bytes[(input & 1 != 0) as usize]
            }""", 40),
            ("""fn main(input: u32) -> u8 {
                let bytes = [10u8, 20, 30, 40];
                if input < 4 { bytes[input as usize] } else { 0 }
            }""", 40),
            ("""fn main(input: u32) -> u8 {
                let bytes = [[10u8, 20], [30, 40]];
                bytes[(input & 1) as usize][((input >> 1) & 1) as usize]
            }""", 40),
            ("""struct Pair { first: u8, second: u8 }
                fn main(input: u32) -> u8 {
                    let pairs = [Pair { first: 10, second: 20 }, Pair { first: 30, second: 40 }];
                    pairs[(input & 1) as usize].second
                }""", 40),
            ("""struct Packet { bytes: [u8; 4] }
                fn main(input: u32) -> u8 {
                    let packet = Packet { bytes: [10, 20, 30, 40] };
                    packet.bytes[(input % 4) as usize]
                }""", 40),
            ("""enum Byte { Empty, Value(u8) }
                fn main(input: u32) -> u8 {
                    let bytes = [Byte::Empty, Byte::Value(40)];
                    match &bytes[(input & 1) as usize] { Byte::Empty => 0, Byte::Value(value) => *value }
                }""", 40),
            ("""fn main(input: u32) -> u8 {
                let mut bytes: [u8; 2]; let index = (input & 1) as usize;
                bytes[index] = 7; bytes[index]
            }""", 7),
        ]
        for source, expected in cases:
            with self.subTest(source=source):
                message = self.build(source, "--input32", "3", "--expect", str(expected), "--run")
                stats = re.search(r"(\d+) bytes of stack, (\d+) instructions", message)
                self.check_raw_boot(expected, *map(int, stats.groups()), 3)

    def test_word_input_derived_borrows(self):
        cases = [
            ("""fn read(bytes: &[u8; 4], index: usize) -> u8 { bytes[index] }
                fn main(input: u32) -> u8 {
                    let bytes = [10u8, 20, 30, 40]; read(&bytes, (input & 3) as usize)
                }""", 40),
            ("""fn flip(byte: &mut u8) { *byte = *byte ^ 90; }
                fn main(input: u32) -> u8 {
                    let mut bytes = [10u8, 20, 30, 40]; let index = (input & 3) as usize;
                    flip(&mut bytes[index]); bytes[index] ^ bytes[0]
                }""", 120),
            ("""fn flip(words: &mut [u16; 2], index: usize) { words[index] = !words[index]; }
                fn main(input: u32) -> u8 {
                    let mut words = [(input >> 16) as u16, (input & 65535) as u16];
                    flip(&mut words, (input & 1) as usize);
                    ((words[0] >> 8) ^ (words[1] >> 8)) as u8
                }""", 187),
        ]
        for source, expected in cases:
            with self.subTest(source=source):
                message = self.build(source, "--input32", "0x89abcdef", "--expect", str(expected), "--run")
                stats = re.search(r"(\d+) bytes of stack, (\d+) instructions", message)
                self.check_raw_boot(expected, *map(int, stats.groups()), 0x89abcdef)

    def test_word_input_derived_index_faults(self):
        for source, error in [
            ("""fn main(input: u32) -> u8 {
                let bytes = [7u8, 8]; bytes[input as usize]
            }""", "cannot prove array index in bounds"),
            ("""fn main(input: u32) -> u8 {
                let bytes = [7u8, 8]; bytes[(input & 3) as usize]
            }""", "cannot prove array index in bounds"),
            ("""fn main(input: u32) -> u8 {
                let mut bytes: [u8; 2]; bytes[0] = 7; bytes[(input & 1) as usize]
            }""", "cannot construct a word proof"),
            ("""fn main(input: u32) -> u8 {
                let bytes = [7u8; 33]; bytes[(input % 33) as usize]
            }""", "exceeds 32 symbolic paths"),
        ]:
            with self.subTest(source=source):
                self.build(source, "--input32", "0", error=error)
                self.assertFalse(self.out.exists())

    def test_word_input_derived_index_certificate(self):
        source = """fn main(input: u32) -> u8 {
            let bytes = [10u8, 20, 30, 40]; bytes[(input & 3) as usize]
        }"""
        self.build(source, "--input32", "3", "--expect", "40", "--run")
        path = self.out / "proof/src/Lib.antt"
        proof = path.read_text()
        altered, count = re.subn(r"(Q\.canonical beforeindex\d+ 6 )0", r"\g<1>1", proof, count=1)
        self.assertEqual(count, 1)
        path.write_text(altered)
        # The selected input uses the final element. The wrong first-element
        # certificate must still be rejected by the independent checker.
        with self.assertRaises(rv32.Error):
            rv32.antt(self.out / "proof", "check", rv32.MODULE, cold=True)

    def test_word_input_derived_index_example(self):
        source = (rv32.HERE / "examples/indexed_bytes.rt").read_text()
        message = self.build(source, "--input32", "0x89abcdef", "--expect", "137", "--run")
        stats = re.search(r"(\d+) bytes of stack, (\d+) instructions", message)
        self.check_raw_boot(137, *map(int, stats.groups()), 0x89abcdef)
        original = (self.out / "firmware.elf").read_bytes()
        bounds = re.search(r"bounds: (\d+) stack bytes / (\d+) instructions", message)
        stack, instructions = map(int, bounds.groups())
        for word in [0, 1, 2, 3, 0xffffffff, 0x11223302, 0x89abcded]:
            expected = word >> (8 * (word & 3)) & 255
            self.build(source, "--input32", str(word), "--expect", str(expected), "--run", "--verify")
            self.assertEqual(original, (self.out / "firmware.elf").read_bytes())
        self.build(source, "--input32", "0", "--max-instructions", str(instructions - 1), error="exceeds limit")
        self.assertEqual(original, (self.out / "firmware.elf").read_bytes())
        self.build(source, "--input32", "0", "--max-stack", str(stack - 1), error="exceeds --max-stack")
        self.assertEqual(original, (self.out / "firmware.elf").read_bytes())

    def test_unsupported_contracts_are_rejected(self):
        for source in [
            "fn main() -> u8 ensures { specs.answer result } { 7 }",
            "fn main() -> u8 requires { result ≡ 0 } { 7 }",
            "fn main(result: u8) -> u8 ensures { result ≡ 7 } { result }",
            "fn f() -> u8 ensures { result ≡ 7 } { 7 } fn main() -> u8 { f() }",
            "fn main() -> u8 ensures { true } { 7 }",
            "fn main() -> u8 ensures { result≡7 } { 7 }",
        ]:
            with self.subTest(source=source):
                args = ("--input", "7") if "main(result:" in source else ()
                self.build(source, *args, error="contracts")
                self.assertFalse(self.out.exists())

    def test_only_main_termination_attributes_are_accepted(self):
        for attribute in ["total", "never_panics", "partial"]:
            with self.subTest(attribute=attribute):
                self.check(f"#[{attribute}] fn main() -> u8 {{ 7 }}", 7)
        for attribute in ["total", "never_panics"]:
            with self.subTest(attribute=attribute):
                self.build(f"#[{attribute}] fn helper() -> u8 {{ loop {{}} }} fn main() -> u8 {{ 7 }}",
                           error="attributes are main-only")

    def test_source_bound_contract_and_prefix_certificates(self):
        source = "fn main() -> u8 ensures { result ≡ 7 } { 7 }"
        self.check(source, 7)
        module = self.out / "proof/src/Lib.antt"
        original = module.read_text()
        changed = source.replace("ensures { result ≡ 7 }", "ensures { result ≡ 8 }")
        # Changing only the recorded clause leaves the compiled body and
        # machine result unchanged. Its source-bound postcondition must fail.
        module.write_text(original.replace(rv32.inputs(source.encode()), rv32.inputs(changed.encode())))
        with self.assertRaisesRegex(rv32.Error, "postcondition"):
            rv32.antt(self.out / "proof", "check", rv32.MODULE)
        # An earlier budget success cannot justify a stronger prefix claim.
        altered = re.sub(r"(pub prefix_budget :.*?→ k < )\d+", r"\g<1>1", original, flags=re.S)
        self.assertNotEqual(original, altered)
        module.write_text(altered)
        with self.assertRaisesRegex(rv32.Error, "prefix_budget"):
            rv32.antt(self.out / "proof", "check", rv32.MODULE)

    def test_every_input_uses_the_same_image(self):
        source = (rv32.HERE / "examples/gray.rt").read_text()
        self.build(source, "--input", "128", "--expect", "0xc0", "--run")
        self.build(source, "--input", "0", "--expect", "0", "--run", "--verify")
        # The host writes one byte to RAM. Never patch or rebuild the code.
        original = (self.out / "firmware.elf").read_bytes()
        for i in range(256):
            with self.subTest(i=i):
                rv32.emulate(self.out, i ^ (i >> 1), i)
        self.assertEqual((self.out / "firmware.elf").read_bytes(), original)

        # Corrupt only the last input's report. The generated certificate
        # must not be able to hide it behind the selected input's result.
        proof = self.out / "proof"
        module = proof / rv32.MODULE
        source = module.read_text()
        head, sep, tail = source.rpartition("(128, 50, 96)")
        self.assertTrue(sep)
        module.write_text(head + "(129, 50, 96)" + tail)
        with self.assertRaisesRegex(rv32.Error, "tested"):
            rv32.antt(proof, "check", rv32.MODULE)

    def test_word_image_and_proof_are_independent_of_the_sample(self):
        source = (rv32.HERE / "examples/high_byte.rt").read_text()
        self.build(source, "--input32", "0x89abcdef", "--expect", "137", "--run")
        self.check_raw_boot(137, 80, 41, 0x89abcdef)
        self.build(source, "--input32", "0xffffff", "--expect", "0", "--run", "--verify", "--no-cache")
        self.check_raw_boot(0, 80, 39, 0xffffff)
        for x in [0, 1, 0x01000000, 0x7fffffff, 0x80000000, 0xffffffff]:
            rv32.emulate(self.out, x >> 24, x, 4)

    def test_word_rgb332(self):
        source = (rv32.HERE / "examples/rgb332.rt").read_text()
        self.build(source, "--input32", "0x00ffaa7f", "--expect", "0xf5", "--run")
        self.check_raw_boot(0xf5, 240, 138, 0x00ffaa7f)
        for rgb in [0, 0xff000000, 0x1f1f3f, 0x202040, 0xff0000, 0xff00, 0xff, 0xffffffff]:
            r, g, b = (rgb >> 16) & 255, (rgb >> 8) & 255, rgb & 255
            expected = (r // 32) * 32 + (g // 32) * 4 + b // 64
            rv32.emulate(self.out, expected, rgb, 4)

    def test_input_faults_are_not_hidden_by_the_selected_byte(self):
        self.build("fn main(x: u8) -> u8 { x + 1 }", "--input", "0", "--expect", "1",
                   error="input 255: MIR fault")
        self.build("fn main(x: u8) -> u8 { if x == 37 { loop {} } x }",
                   "--input", "0", error="input 37: no MIR run")
        self.build("fn main(x: u16) -> u8 { 42 }", "--input", "0",
                   error="expected fn main(input: u8)")
        self.build("fn main() -> u8 { 42 }", "--input", "0", error="expected fn main(input: u8)")
        self.build("fn main(x: u8) -> u8 { x }", error="main isn't a fn")
        self.assertFalse(self.out.exists())

    def test_word_operations_and_reassignment(self):
        x = 0x86ab13f4
        for expr, expected in [
            ("((x & 15) * 15) + 20", 80), ("255 - (x & 255)", 11),
            ("(x << 3) >> 24", 53), ("x / 0x80000800", 1),
        ]:
            with self.subTest(expression=expr):
                self.build("fn main(x: u32) -> u8 { (" + expr + ") as u8 }",
                           "--input32", str(x), "--expect", str(expected), "--run")
        source = """fn main(x: u32) -> u8 {
            let mut y = x;
            y = y ^ (y >> 16);
            (y % 251) as u8
        }"""
        self.build(source, "--input32", str(x), "--expect", str((x ^ (x >> 16)) % 251), "--run")

    def test_word_comparisons_are_unsigned(self):
        boundary = 0x80000000
        for op, results in [("<", (1, 0, 0)), (">", (0, 0, 1)), ("<=", (1, 1, 0)),
                            (">=", (0, 1, 1)), ("==", (0, 1, 0)), ("!=", (1, 0, 1))]:
            with self.subTest(op=op):
                source = f"fn main(x: u32) -> u8 {{ (x {op} 0x80000000) as u8 }}"
                self.build(source, "--input32", hex(boundary), "--expect", str(results[1]))
                for x, expected in zip([boundary - 1, boundary, boundary + 1], results):
                    rv32.emulate(self.out, expected, x, 4)

    def test_word_clamp_follows_both_paths(self):
        source = (rv32.HERE / "examples/clamp.rt").read_text()
        self.build(source, "--input32", "0", "--expect", "0", "--run")
        self.build(source, "--input32", "0xffffffff", "--expect", "255", "--run", "--verify")
        for x, count in [(0, 49), (1, 51), (255, 51), (256, 50), (0xffffffff, 50)]:
            self.check_raw_boot(min(x, 255), 96, count, x)

        # The profile of the arm skipped at x = 0 must also be exact.
        proof = self.out / "proof"
        module = proof / rv32.MODULE
        original = module.read_text()
        changed = original.replace("Exit.report 42 96", "Exit.report 43 96")
        self.assertNotEqual(original, changed)
        module.write_text(changed)
        with self.assertRaisesRegex(rv32.Error, r"in `Path\d+\.machine`"):
            rv32.antt(proof, "check", rv32.MODULE)

    def test_word_guarded_arithmetic(self):
        for body, x, expected in [
            ("if x == 0 { 0 } else { (255u32 / x) as u8 }", 10, 25),
            ("if x >= 32 { 0 } else { ((1u32 << x) & 255) as u8 }", 7, 128),
            ("if x >= 0xffffff00 { (x - 0xffffff00) as u8 } else { 0 }", 0xffffffff, 255),
            ("let y = if x < 32 { x * 4 } else { x >> 25 }; y as u8", 31, 124),
            ("if x > 255 { 255 } else { if x < 100 { 0 } else { x as u8 } }", 100, 100),
        ]:
            with self.subTest(body=body):
                self.build("fn main(x:u32) -> u8 { " + body + " }",
                           "--input32", str(x), "--expect", str(expected), "--run")
        for expr, error in [("(x + 1) as u8", "without overflow"), ("x as u8", "cannot prove u8"),
                            ("(1u32 >> x) as u8", "shift count"), ("(1u32 / 0) as u8", "divisor")]:
            self.build("fn main(x:u32) -> u8 { if x == 0 { 42 } else { " + expr + " } }",
                       "--input32", "0", "--expect", "42", error=error)

    def test_word_loop_exits_on_every_iteration(self):
        source = (rv32.HERE / "examples/byte_length.rt").read_text()
        self.build(source, "--input32", "0xffffffff", "--run", "--expect", "4")
        self.build(source, "--input32", "0", "--verify", "--expect", "0")
        for n, count in enumerate([63, 132, 199, 266, 333]):
            hi = (1 << (8 * n)) - 1
            self.check_raw_boot(n, 192, count, hi)
            if n:
                rv32.emulate(self.out, n, (hi >> 8) + 1, 4)

    def test_word_break_return_and_nontermination(self):
        source = """fn main(mut x:u32) -> u8 {
            loop {
                if x < 256 { break; }
                x = x >> 8;
            }
            x as u8
        }"""
        self.build(source, "--input32", "0x12345678", "--run", "--expect", "0x12")
        source = "fn main(x:u32) -> u8 { if x > 255 { return 255; } x as u8 }"
        self.build(source, "--input32", "256", "--run", "--expect", "255")
        rv32.emulate(self.out, 123, 123, 4)
        self.build("fn main(x:u32) -> u8 { while x != 0 {} 0 }", "--input32", "0",
                   error="cannot establish loop exit")

    def test_word_short_circuit_and_complements(self):
        source = """fn main(x:u32)->u8 {
            if x == 0 || !(x <= 255) { return 0; }
            !((255u32 / x) as u8)
        }"""
        self.build(source,
                   "--input32", "11", "--expect", "232", "--run")
        for x in [0, 1, 254, 255, 256, 0xffffffff]:
            expected = 255 - 255 // x if 0 < x <= 255 else 0
            rv32.emulate(self.out, expected, x, 4)
        self.build("fn main(x:u32)->u8 { (!(x < 11)) as u8 }", "--input32", "11", "--expect", "1")
        rv32.emulate(self.out, 0, 10, 4)
        self.build("fn main(x:u32)->u8 { ((!x) >> 24) as u8 }", "--input32", "0x12345678",
                   "--expect", "0xed", "--run")

    def test_word_ordered_difference(self):
        source = """fn main(x:u32) -> u8 {
            let a = (x & 255) as u8;
            let b = ((x >> 8) & 255) as u8;
            if a < b { b - a } else { a - b }
        }"""
        self.build(source, "--input32", "0x457e", "--expect", "57", "--run")
        for x in [0, 0x7e45, 0xff00, 0xffff, 0x800000ff]:
            rv32.emulate(self.out, abs((x & 255) - ((x >> 8) & 255)), x, 4)

    def test_word_proof_path_limit(self):
        choices = " ".join(f"if (x & {1 << i}) != 0 {{ n = n + 1; }}" for i in range(6))
        self.build("fn main(x:u32)->u8 { let mut n = 0u32; " + choices + " n as u8 }",
                   "--input32", "0", error="exceeds 32 symbolic paths")
        self.assertFalse(self.out.exists())

    def test_word_crc8_step(self):
        source = (rv32.HERE / "examples/crc8_step.rt").read_text()
        self.build(source, "--input32", "0", "--expect", "0", "--run")
        self.check_raw_boot(0, 304, 917, 0)
        crc = 0
        for data in b"123456789":
            packed = (crc << 8) | data
            crc ^= data
            for _ in range(8):
                crc = ((crc << 1) ^ (0x07 if crc & 0x80 else 0)) & 255
            rv32.emulate(self.out, crc, 0xffee0000 | packed, 4)
        self.assertEqual(crc, 0xf4)
        self.check_raw_boot(crc, 304, 919, packed)

    def test_word_byte_match_and_strict_width(self):
        self.build("""fn main(x:u32)->u8 {
            match (x & 3) as u8 { 0 => 91, 1 => 55, 2 => 44, _ => 0 }
        }""", "--input32", "0", "--expect", "91")
        for key, value in enumerate([91, 55, 44, 0]):
            rv32.emulate(self.out, value, 0xfffffffc | key, 4)
        self.build("fn main(x:u32)->u8 { match x { 0 | 1 => x as u8, 3 => 99, _ => 255 } }",
                   "--input32", "1", "--expect", "1", "--run")
        for key, value in [(0, 0), (3, 99), (0xffffffff, 255)]:
            rv32.emulate(self.out, value, key, 4)
        for expr, error in [("v + 1", "without overflow"), ("1u8 << (v & 15)", "byte shift count")]:
            self.build("fn main(x:u32)->u8 { let v = (x & 255) as u8; " + expr + " }",
                       "--input32", "0", error=error)

    def test_firmware_budgets_cover_unselected_inputs(self):
        source = (rv32.HERE / "examples/recursive_length.rt").read_text()
        # Zero needs just 208 bytes and 71 instructions, but another word
        # reaches the fifth frame. Check both sides of each boundary.
        self.build(source, "--input32", "0", "--max-stack", "719", error="stack bound 720")
        self.build(source, "--input32", "0", "--max-instructions", "320", error="instruction bound 321")
        gray = (rv32.HERE / "examples/gray.rt").read_text()
        self.build(gray, "--input", "0", "--max-instructions", "49", error="instruction bound 50")
        self.assertFalse(self.out.exists())
        message = self.build(source, "--input32", "0", "--max-stack", "720", "--max-instructions", "321")
        self.assertIn("bounds: 720 stack bytes / 321 instructions", message)
        self.assertIn("208 bytes of stack, 71 instructions", message)

        # Lower just the bound in the theorem, leaving the program,
        # proof of behavior and selected sample untouched.
        proof = self.out / "proof"
        module = proof / rv32.MODULE
        original = module.read_text()
        changed = original.replace("stack = 720", "stack = 719")
        self.assertNotEqual(changed, original)
        module.write_text(changed)
        with self.assertRaisesRegex(rv32.Error, "in `resources`"):
            rv32.antt(proof, "check", rv32.MODULE)

    def test_word_recursive_stack_and_return(self):
        source = (rv32.HERE / "examples/recursive_length.rt").read_text()
        self.build(source, "--input32", "0", "--expect", "0", "--run")
        self.build(source, "--input32", "0xffffffff", "--expect", "4", "--verify", "--run")
        for n, (peak, count) in enumerate([(208, 71), (336, 135), (464, 197), (592, 259), (720, 321)]):
            self.check_raw_boot(n, peak, count, (1 << (8 * n)) - 1)

    def test_word_byte_argument_and_early_returns(self):
        source = (rv32.HERE / "examples/contrast.rt").read_text()
        self.build(source, "--input32", "0x80000000", "--expect", "130")
        for pixel in range(256):
            with self.subTest(pixel=pixel):
                x = (pixel << 24) | 0xabcdef
                expected = max(0, min(255, (pixel - 16) * 255 // 219))
                rv32.emulate(self.out, expected, x, 4)
        for pixel, expected, count in [(16, 0, 113), (17, 1, 186), (234, 253, 186), (235, 255, 139)]:
            self.check_raw_boot(expected, 384, count, pixel << 24)

    def test_word_argument_registers_and_callee_guards(self):
        source = """fn fold(a:u32,b:u32,c:u32,d:u32,e:u32,f:u32,g:u32,h:u32) -> u32 {
            (a ^ b ^ c ^ d ^ e ^ f ^ g ^ h) & 255
        }
        fn main(x:u32) -> u8 { fold(0,1,2,3,4,5,6,x) as u8 }"""
        self.build(source, "--input32", "0xaa", "--run", "--expect", "0xad")
        source = """fn fits(n:u32) -> bool { n <= 255 }
        fn main(x:u32) -> u8 {
            let ok = fits(x);
            if ok { x as u8 } else { 255 }
        }"""
        self.build(source, "--input32", "11", "--run", "--expect", "11")
        rv32.emulate(self.out, 255, 0xffffffff, 4)
        self.build("""fn bad(x:u32)->u32 { x + 1 }
            fn main(x:u32)->u8 { if x == 0 { 0 } else { (bad(x) & 255) as u8 } }""",
            "--input32", "0", error="without overflow")

    def test_a_passing_word_sample_is_insufficient(self):
        # All three expressions are defined at zero. Elsewhere they can fault.
        for expr, reason in [("x >> 23", "cannot prove u8 cast"),
                             ("(x + 1) & 255", "without overflow"),
                             ("(0u32 - x) & 255", "without underflow")]:
            with self.subTest(expression=expr):
                self.build("fn main(x: u32) -> u8 { (" + expr + ") as u8 }",
                           "--input32", "0", error=reason)
        self.build("fn main(x: u8) -> u8 { x }", "--input32", "0", error="expected fn main(input: u32)")
        self.assertFalse(self.out.exists())

    def test_word_kernel_rejects_a_different_answer_agreeing_at_zero(self):
        source = (rv32.HERE / "examples/high_byte.rt").read_text()
        self.build(source, "--input32", "0", "--expect", "0")
        proof = self.out / "proof"
        module = proof / rv32.MODULE
        original = module.read_text()
        # Change only the function in the theorem. Both expressions return
        # zero at x = 0; the symbolic proof must reject their disagreement.
        changed = re.sub(r"answer x =.*?\n\n", "answer x = 0\n\n", original, flags=re.S)
        self.assertNotEqual(changed, original)
        module.write_text(changed)
        with self.assertRaisesRegex(rv32.Error, "in `mir`|in `rv`"):
            rv32.antt(proof, "check", rv32.MODULE)

    def test_machine_guards(self):
        rv32.antt(rv32.HERE, "check", "src/Tests.antt")

    def assemble(self, assembly):
        (self.work / "code.s").write_text("\n".join(assembly) + "\n")
        for cmd in [
            ["as", "-march=rv32im", "-mabi=ilp32", "-mno-relax", "code.s", "-o", "code.o"],
            ["ld", "-m", "elf32lriscv", "--no-relax", "-Ttext", "0x80000000",
             "code.o", "-o", "code.elf"],
            ["objcopy", "-O", "binary", "code.elf", "code.bin"],
        ]:
            subprocess.run(["riscv64-unknown-elf-" + cmd[0], *cmd[1:]], cwd=self.work, check=True)
        return (self.work / "code.bin").read_bytes()

    def check_machine(self, body, expected):
        # The independent assembler supplies bytes to both the model and
        # QEMU. Every register and initial stack word remains arbitrary in
        # the kernel proof; the program must explicitly initialize its data.
        assembly = [".text", ".global _start", "_start:", "li sp,0x80020000", "addi sp,sp,-16"]
        assembly += body
        assembly += ["slli t0,a0,16", "li t1,0x3333", "or t0,t0,t1", "addi sp,sp,16",
                     "li t1,0x100000", "sw t0,0(t1)"]
        raw = self.assemble(assembly)
        image = [w for (w,) in struct.iter_unpack("<I", raw)]
        (self.work / "src").mkdir(exist_ok=True)
        (self.work / "antt-project.json").write_text(rv32.project(self.work))
        (self.work / rv32.MODULE).write_text(
            "from RattleRV32.Machine use Initial, run\n"
            "from RattleReference.Prelude use List, [], some, ℕ, ◌∷◌\n"
            "from std.Path use refl, ◌≡◌\n"
            "abbrev image : List ℕ\nimage = " + rv32.numbers(image) +
            f"\npub agrees : (s : Initial) → run s image {len(image)} ≡ some ({expected}, {len(image)}, 16)\n"
            "agrees s = refl\n")
        rv32.antt(self.work, "check", rv32.MODULE)
        self.out.mkdir(exist_ok=True)
        (self.out / "firmware.bin").write_bytes(raw)
        self.check_raw_boot(expected, 16, len(image))

    def test_subword_memory_matches_qemu(self):
        cases = [
            (["li t0,0x11223344", "sw t0,0(sp)", "li t0,0xaa", "sb t0,1(sp)",
              "li t0,0xbbcc", "sh t0,2(sp)", "lw t0,0(sp)", "srli a0,t0,8", "andi a0,a0,255"], 170),
            (["sw zero,0(sp)", "li t0,0x80", "sb t0,0(sp)", "lb t0,0(sp)", "slt a0,t0,zero"], 1),
            (["li t0,0x80", "sb t0,0(sp)", "lbu a0,0(sp)"], 128),
            (["li t0,0x8001", "sh t0,0(sp)", "lh t0,0(sp)", "slt a0,t0,zero"], 1),
            (["li t0,0x8001", "sh t0,0(sp)", "lhu t0,0(sp)", "srli a0,t0,8"], 128),
            (["li t0,0x11223344", "sw t0,0(sp)", "sb zero,1(sp)", "li t0,0x01020304",
              "sw t0,0(sp)", "lbu a0,1(sp)"], 3),
        ]
        for body, expected in cases:
            with self.subTest(body=body):
                self.check_machine(body, expected)

    def test_high_multiply_pc_relative_and_fence_match_qemu(self):
        operands = [(0, 0), (1, 1), (0xffffffff, 0xffffffff), (0x80000000, 2),
                    (0x80000000, 0x80000000), (0x7fffffff, 0xffffffff),
                    (0xffffffff, 0x7fffffff), (0x89abcdef, 0x76543210)]

        def signed(n):
            return n - 2**32 if n >= 2**31 else n

        for op in ["mulh", "mulhsu", "mulhu"]:
            for a, b in operands:
                with self.subTest(op=op, a=a, b=b):
                    x = signed(a) if op != "mulhu" else a
                    y = signed(b) if op == "mulh" else b
                    high = ((x * y) >> 32) & 0xffffffff
                    self.check_machine([f"li t0,{a}", f"li t1,{b}", f"{op} t0,t0,t1",
                                        f"li t1,{high}", "xor a0,t0,t1", "sltiu a0,a0,1"], 1)
        self.check_machine(["auipc t0,1", "li t1,0x80001008", "xor a0,t0,t1",
                            "sltiu a0,a0,1", "fence rw,rw"], 1)

    def test_encoding_against_gnu_as(self):
        # Let the GNU linker resolve PC-relative relocations. Exercise carries
        # into LUI, the scattered J immediate, and the frame offset limits.
        asm = [".text", ".global _start", "_start:"]
        expressions = []
        for n in (0, 1, 2047, 2048, 4095, 4096, 0x7FFFFFFF, 0x80000000,
                  0x80000800, 0xFFFFF7FF, 0xFFFFF800, 0xFFFFFFFF):
            asm.append(f"li a0,{n}")
            expressions.append(f"li 10 {n}")
        for delta in (-65532, -4096, -2048, -4, 4, 2044, 2048, 4096, 65532):
            asm.append(f"jal ra,.{delta:+d}")
            expressions.append(f"[ jal 1 65536 {65536 + delta} ]")
        asm.extend(["addi sp,sp,-2032", "sw a7,2028(sp)", "lw t0,2028(sp)",
                    "bgeu sp,t0,.+8", "remu t0,t0,t1", "jalr zero,0(ra)"])
        expressions.append("[ addi 2 2 2064, sw 17 2 2028, lw 5 2 2028, over 7 2 5, "
                           "alu 1 7 5 5 6, imm 0x67 0 0 1 0 ]")
        asm.extend(["lb t0,-2048(sp)", "lh t0,2046(sp)", "lbu t0,2047(sp)", "lhu t0,0(sp)",
                    "sb t0,-2048(sp)", "sh t0,2046(sp)", "auipc t0,0xfffff", "fence rw,rw",
                    "mulh t0,t0,t1", "mulhsu t0,t0,t1", "mulhu t0,t0,t1"])
        expressions.append("[ lb 5 2 2048, lh 5 2 2046, lbu 5 2 2047, lhu 5 2 0, "
                           "sb 5 2 2048, sh 5 2 2046, auipc 5 1048575, fence 3 3, "
                           "alu 1 1 5 5 6, alu 1 2 5 5 6, alu 1 3 5 5 6 ]")
        words = [w for (w,) in struct.iter_unpack("<I", self.assemble(asm))]
        (self.work / "src").mkdir()
        (self.work / "antt-project.json").write_text(rv32.project(self.work))
        (self.work / rv32.MODULE).write_text(
            "from RattleRV32.Encode use addi, alu, auipc, fence, imm, jal, lb, lbu, lh, lhu, li, lw, over, sb, sh, sw\n"
            "from RattleReference.Prelude use List, [], ℕ, ◌++◌, ◌∷◌\n"
            "from std.Path use refl, ◌≡◌\n\n"
            "abbrev encoded : List ℕ\nencoded = " + " ++ ".join(expressions) +
            "\n\npub matches : encoded ≡ " + rv32.numbers(words) + "\nmatches = refl\n",
            encoding="utf-8",
        )
        rv32.antt(self.work, "check", rv32.MODULE)

    def test_verify_checks_each_artifact_and_the_source(self):
        source = "fn main() -> u8 { 17 }"
        self.check(source, 17)
        self.build(source, "--verify", "--no-cache", "--run")
        self.build(source, "--expect", "9", error="MIR returned 17")
        self.build(source + " // different bytes", "--verify", error="Lib.antt differs")
        for name in ["firmware.bin", "firmware.elf", "proof/src/Lib.antt", "proof/antt-project.json"]:
            with self.subTest(name=name):
                path = self.out / name
                original = path.read_bytes()
                changed = original[:-1] + bytes([original[-1] ^ 1])
                path.write_bytes(changed)
                self.build(source, "--verify", error=f"{name} differs")
                self.assertEqual(path.read_bytes(), changed)
                path.write_bytes(original)

    def test_failed_publication_preserves_existing_image(self):
        self.out.mkdir()
        old = self.out / "firmware.bin"
        old.write_bytes(b"previous build")
        (self.out / "proof").symlink_to(self.work, target_is_directory=True)
        self.build("fn main() -> u8 { 0 }", error="symlink")
        self.assertEqual(old.read_bytes(), b"previous build")
        self.assertFalse((self.work / "antt-project.json").exists())
        self.assertFalse((self.out / "firmware.elf").exists())

    def test_kernel_checks_even_dead_code_and_byte_order(self):
        peak, count = self.check("fn main() -> u8 { 3 }", 3)
        raw = (self.out / "firmware.bin").read_bytes()
        proof = self.out / "proof"

        def reject(words, binary, failed, elf=None):
            cert = rv32.certificate(self.source.read_bytes(), words, binary,
                                    elf or rv32.elf32(binary), 3, count, peak)
            (proof / rv32.MODULE).write_text(cert, encoding="utf-8")
            with self.assertRaisesRegex(rv32.Error, failed):
                rv32.antt(proof, "check", rv32.MODULE)

        image = [x for (x,) in struct.iter_unpack("<I", raw)]
        reject(image, raw[:4][::-1] + raw[4:], "decoded")
        elf = bytearray((self.out / "firmware.elf").read_bytes())
        elf[24] ^= 4  # Change e_entry, preserving the segment bytes.
        reject(image, raw, "segment", elf)
        # The last word is after main's return. Even changing both representations
        # consistently to a NOP must invalidate the proof of code generation.
        reject(image[:-1] + [0x13], raw[:-4] + struct.pack("<I", 0x13), "emitted")
        reject([0] + image[1:], bytes(4) + raw[4:], "executed")


if __name__ == "__main__":
    unittest.main()
