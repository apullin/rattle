"""Universal word-input tests exercised by every embedded backend.

Each harness supplies its target, a build method and an independent
flat-binary boot check for the reported stack use and instruction count.
"""
from pathlib import Path
import re

from . import firmware

EXAMPLES = Path(__file__).resolve().parents[1] / "rv32im" / "examples"


class WordCases:
    def test_word_source_contracts_follow_every_path(self):
        self.build((EXAMPLES / "clamp.rt").read_text(),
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
            ((EXAMPLES / "borrowed_byte.rt").read_text(), 211),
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
                source = (EXAMPLES / f"{name}.rt").read_text()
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
        with self.assertRaises(firmware.Error):
            firmware.antt(self.target, self.out / "proof", "check", firmware.MODULE, cold=True)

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
        source = (EXAMPLES / "halfword_packet.rt").read_text()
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
        altered, count = re.subn(r"(Q\.canonical beforeindex\d+ \d+ )0", r"\g<1>1", proof, count=1)
        self.assertEqual(count, 1)
        path.write_text(altered)
        # The selected input uses the final element. The wrong first-element
        # certificate must still be rejected by the independent checker.
        with self.assertRaises(firmware.Error):
            firmware.antt(self.target, self.out / "proof", "check", firmware.MODULE, cold=True)

    def test_word_input_derived_index_example(self):
        source = (EXAMPLES / "indexed_bytes.rt").read_text()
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

    def test_word_two_variable_operands(self):
        # The zero-divisor case takes the early return, even though the
        # selected sample takes the longer path through both operations.
        source = """fn main(x: u32) -> u8 {
            let d = x & 255;
            if d == 0 { return 0; }
            let q = x / d;
            let r = x % d;
            ((q ^ r) & 255) as u8
        }"""
        message = self.build(source, "--input32", "0xffffffff", "--expect", "1", "--run")
        stats = re.search(r"(\d+) bytes of stack, (\d+) instructions", message)
        self.check_raw_boot(1, *map(int, stats.groups()), 0xffffffff)
        for x in [0, 1, 2, 255, 256, 0x7fffffff, 0x80000000, 0x80000001, 0x89abcdef]:
            d = x & 255
            expected = ((x // d) ^ (x % d)) & 255 if d else 0
            self.target.emulate(self.out, expected, x, 4)

    def test_word_comparisons_are_unsigned(self):
        boundary = 0x80000000
        for op, results in [("<", (1, 0, 0)), (">", (0, 0, 1)), ("<=", (1, 1, 0)),
                            (">=", (0, 1, 1)), ("==", (0, 1, 0)), ("!=", (1, 0, 1))]:
            with self.subTest(op=op):
                source = f"fn main(x: u32) -> u8 {{ (x {op} 0x80000000) as u8 }}"
                self.build(source, "--input32", hex(boundary), "--expect", str(results[1]))
                for x, expected in zip([boundary - 1, boundary, boundary + 1], results):
                    self.target.emulate(self.out, expected, x, 4)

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
        self.target.emulate(self.out, 123, 123, 4)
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
            self.target.emulate(self.out, expected, x, 4)
        self.build("fn main(x:u32)->u8 { (!(x < 11)) as u8 }", "--input32", "11", "--expect", "1")
        self.target.emulate(self.out, 0, 10, 4)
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
            self.target.emulate(self.out, abs((x & 255) - ((x >> 8) & 255)), x, 4)

    def test_word_proof_path_limit(self):
        choices = " ".join(f"if (x & {1 << i}) != 0 {{ n = n + 1; }}" for i in range(6))
        self.build("fn main(x:u32)->u8 { let mut n = 0u32; " + choices + " n as u8 }",
                   "--input32", "0", error="exceeds 32 symbolic paths")
        self.assertFalse(self.out.exists())

    def test_word_byte_match_and_strict_width(self):
        self.build("""fn main(x:u32)->u8 {
            match (x & 3) as u8 { 0 => 91, 1 => 55, 2 => 44, _ => 0 }
        }""", "--input32", "0", "--expect", "91")
        for key, value in enumerate([91, 55, 44, 0]):
            self.target.emulate(self.out, value, 0xfffffffc | key, 4)
        self.build("fn main(x:u32)->u8 { match x { 0 | 1 => x as u8, 3 => 99, _ => 255 } }",
                   "--input32", "1", "--expect", "1", "--run")
        for key, value in [(0, 0), (3, 99), (0xffffffff, 255)]:
            self.target.emulate(self.out, value, key, 4)
        for expr, error in [("v + 1", "without overflow"), ("1u8 << (v & 15)", "byte shift count")]:
            self.build("fn main(x:u32)->u8 { let v = (x & 255) as u8; " + expr + " }",
                       "--input32", "0", error=error)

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
        source = (EXAMPLES / "high_byte.rt").read_text()
        self.build(source, "--input32", "0", "--expect", "0")
        proof = self.out / "proof"
        module = proof / firmware.MODULE
        original = module.read_text()
        # Change only the function in the theorem. Both expressions return
        # zero at x = 0; the symbolic proof must reject their disagreement.
        changed = re.sub(r"answer x =.*?\n\n", "answer x = 0\n\n", original, flags=re.S)
        self.assertNotEqual(changed, original)
        module.write_text(changed)
        with self.assertRaisesRegex(firmware.Error, "in `mir`|in `machine`"):
            firmware.antt(self.target, proof, "check", firmware.MODULE)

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
        self.target.emulate(self.out, 255, 0xffffffff, 4)
        self.build("""fn bad(x:u32)->u32 { x + 1 }
            fn main(x:u32)->u8 { if x == 0 { 0 } else { (bad(x) & 255) as u8 } }""",
            "--input32", "0", error="without overflow")

    def test_word_eight_arguments_with_hidden_result(self):
        source = """struct Bytes { a: u8, b: u8 }
            fn mix(a:u8,b:u8,c:u8,d:u8,p:Bytes,q:&u8,e:u8) -> Bytes {
                Bytes { a: a ^ b ^ c ^ d, b: p.a ^ p.b ^ *q ^ e }
            }
            fn main(x:u32) -> u8 {
                let top = (x >> 24) as u8;
                let low = (x & 255) as u8;
                let result = mix(1, 2, 3, top, Bytes { a: 11, b: 21 }, &low, 7);
                result.a ^ result.b
            }"""
        expected = 0x89 ^ 11 ^ 21 ^ 0xef ^ 7
        message = self.build(source, "--input32", "0x89abcdef", "--expect", str(expected), "--run")
        stats = re.search(r"(\d+) bytes of stack, (\d+) instructions", message)
        self.check_raw_boot(expected, *map(int, stats.groups()), 0x89abcdef)
        for x in [0, 1, 255, 0x80000000, 0xffffffff]:
            self.target.emulate(self.out, (x >> 24) ^ 11 ^ 21 ^ (x & 255) ^ 7, x, 4)
