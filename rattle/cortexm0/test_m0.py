"""Exercise real Rattle lowering, AnTT certificates, and Cortex-M0 QEMU."""
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest

import m0
from embedded import firmware
from embedded.word_cases import WordCases

EXAMPLES = m0.HERE.parent / "rv32im/examples"


class FirmwareTests(WordCases, unittest.TestCase):
    target = m0.TARGET

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.source = self.work / "input.rt"
        self.out = self.work / "output"
        self.proof = self.out / "proof"

    def build(self, source, *options, error=None):
        self.source.write_text(source, encoding="utf-8")
        result = subprocess.run([
            sys.executable, "-B", m0.HERE / "m0.py", self.source, "-o", self.out, *options,
        ], capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 1 if error else 0, result.stdout + result.stderr)
        if error:
            self.assertIn(error, result.stderr)
        return result.stdout

    def check(self, source, expected, *options):
        result = self.build(source, "--expect", str(expected), "--run", *options)
        self.assertIn(f"MIR = model = QEMU = {expected};", result)
        stats = re.search(r"(\d+) bytes of stack, (\d+) instructions", result)
        return tuple(map(int, stats.groups()))

    def firmware(self):
        raw = (self.out / "firmware.bin").read_bytes()
        code = raw[m0.RESET:]
        return raw, [n for n, in struct.iter_unpack("<H", code)]

    def check_raw_boot(self, status, peak, count, word):
        return self.check_trace(status, peak, count, word, size=4)

    def check_trace(self, status, peak, count, value=None, size=1):
        # Flat binary boot takes the core through its vector table. Compare
        # every PC and SP, including BL, the return through BX and BKPT.
        raw, image = self.firmware()
        self.assertEqual(raw[:8], struct.pack("<II", 0x20004000, 193))
        self.assertEqual(raw[8:192], bytes(184))
        cmd = [*m0.QEMU, *m0.boot_input(value, size), "-kernel", "firmware.bin",
               "-accel", "tcg,one-insn-per-tb=on", "-d", "cpu,nochain", "-D", "trace.log"]
        proc = subprocess.run(cmd, cwd=self.out, capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, status, proc.stderr)
        trace = (self.out / "trace.log").read_text()
        rows = re.findall(r"R13=([0-9a-f]+) R14=[0-9a-f]+ R15=([0-9a-f]+)", trace)
        actual = [(int(pc, 16), int(sp, 16)) for sp, pc in rows]
        self.assertEqual(len(actual), count)
        self.assertEqual(actual[0], (192, 0x20004000))
        self.assertEqual(raw[actual[-1][0]:actual[-1][0] + 2], b"\xab\xbe")
        self.assertEqual(actual[-1][1], m0.STACK_TOP)
        self.assertEqual(m0.STACK_TOP - min(sp for _, sp in actual), peak)
        self.assertTrue(all(sp % 8 == 0 for _, sp in actual))

        initial = "unknown" if value is None else f"(supply unknown {value})"
        (self.work / "src").mkdir(exist_ok=True)
        (self.work / "antt-project.json").write_text(m0.project(self.work))
        (self.work / firmware.MODULE).write_text(f"""
from RattleReference.Prelude use List, [], ℕ, ◌∷◌, some, none, suc, zero
from RattleM0.Machine use State, advance, start, unknown, next, halt, supply

abbrev image : List ℕ
image = {firmware.numbers(image)}

abbrev trace : ℕ → State → List ℕ
trace zero _ = []
trace (suc k) s = s.pc ∷ s.sp ∷ elim (advance image s) [
  | some (next t) ↦ trace k t
  | some (halt n) ↦ [ 0, n ]
  | none ↦ []
]

abbrev pub path : List ℕ
path = trace {count} (start {initial})
""")
        path = m0.antt(self.work, "nf", "--whole", firmware.MODULE, "path")
        values = list(map(int, re.findall(r"(\d+)\s*∷", path)))
        self.assertEqual(len(values), 2 * count + 2)
        self.assertEqual(list(zip(values[::2], values[1::2])), actual + [(0, status)])
        return actual

    def test_examples(self):
        for name, expected in [("gcd", 21), ("crc8", 244), ("array_sum", 16)]:
            with self.subTest(name=name):
                stats = self.check((EXAMPLES / f"{name}.rt").read_text(), expected)
                self.check_trace(expected, *stats)

    def test_all_byte_inputs(self):
        source = (EXAMPLES / "gray.rt").read_text()
        stats = self.check(source, 31, "--input", "21")
        self.check_trace(31, *stats, value=21)
        for value in range(256):
            with self.subTest(value=value):
                m0.emulate(self.out, value ^ (value >> 1), value)
        self.check(source, 128, "--input", "255", "--verify",
                   "--max-stack", str(stats[0]), "--max-instructions", str(stats[1]))

    def test_decoder_guards(self):
        m0.antt(m0.HERE, "check", "src/Tests.antt", cold=True)

    def test_signed_widths_comparisons_and_recursion(self):
        cases = [
            ("fn main() -> u8 { !0u8 }", 255),
            ("fn main() -> u8 { ((!0usize) >> 31) as u8 }", 1),
            ("""fn pick(x: i8) -> u8 { match x { -128 => 100, -1 => 43, _ => 2 } }
                fn main() -> u8 { pick(-128) + pick(-1) + pick(4) }""", 145),
            ("""fn test(a: i32, b: i32) -> bool {
                    a < b && b > a && a <= b && b >= a && a != b && !(a == b)
                }
                fn main() -> u8 { if test(-2147483648, 2147483647) { 14 } else { 3 } }""", 14),
            ("""fn f(n: u32) -> u32 { if n < 2 { 1 } else { n * f(n - 1) } }
                fn main() -> u8 { (f(6) % 251) as u8 }""", 218),
            ("""fn sum(a: u8, b: u8, c: u8, d: u8) -> u8 { a+b+c+d }
                fn main() -> u8 { sum(7, 9, 11, 13) }""", 40),
        ]
        for source, expected in cases:
            with self.subTest(source=source):
                self.check(source, expected)

    def test_software_division(self):
        # Exercise both ends of the normalization loop, shifts of a
        # negative signed operand and the sign rules for / and %.
        signed = """fn pair(a: i32, b: i32, q: i32, r: i32) -> bool {
            a / b == q && a % b == r
        }
        fn main() -> u8 {
            if pair(-31, 4, -7, -3) && pair(31, -4, -7, 3)
                && pair(-31, -4, 7, -3) && pair(-2147483648, 2, -1073741824, 0)
                && (-7i16 >> 1) == -4 { 178 } else { 1 }
        }"""
        unsigned = """fn pair(a: u32, b: u32, q: u32, r: u32) -> bool {
            a / b == q && a % b == r
        }
        fn main() -> u8 {
            if pair(0xffffffff, 1, 0xffffffff, 0)
                && pair(0xffffffff, 0x80000000, 1, 0x7fffffff)
                && pair(17, 0xffffffff, 0, 17) && pair(0, 8, 0, 0) { 231 } else { 0 }
        }"""
        for source, expected in [(signed, 178), (unsigned, 231)]:
            with self.subTest(expected=expected):
                self.check_trace(expected, *self.check(source, expected))

    def test_aggregate_layouts_and_mutation(self):
        cases = [
            ("""struct Pair { a: i8, b: i16, c: u32 }
                fn make() -> Pair { Pair { a: -2, b: -257, c: 70 } }
                fn get(p: Pair) -> u8 {
                    if p.a < 0 && p.b < -256 { p.c as u8 } else { 0 }
                }
                fn main() -> u8 { get(make()) }""", 70),
            ("""enum E { Empty, Value(u8) }
                fn pick(xs: [E; 2]) -> u8 {
                    match &xs[0] { E::Empty => 0, E::Value(n) => *n }
                }
                fn main() -> u8 { pick([E::Value(239), E::Empty]) }""", 239),
            ("""fn increment(x: &mut u16) { *x += 1; }
                fn main() -> u8 {
                    let mut data = [255u16; 4];
                    increment(&mut data[1]);
                    let p = ((), data[1], data[2], ());
                    (p.1 - p.2) as u8
                }""", 1),
        ]
        for source, expected in cases:
            with self.subTest(source=source):
                self.check_trace(expected, *self.check(source, expected))

    def test_rejections_do_not_publish(self):
        for body in ["12 / 0", "1u8 << 8", "let x: u8; x", "300u16 as u8",
                     "let a = [1u8, 2]; a[2]", "let x = { let n = 3u8; &n }; *x"]:
            with self.subTest(body=body):
                self.build("fn main() -> u8 { " + body + " }", error="MIR fault")
        self.build("fn main() -> u8 { 1u64 as u8 }", error="wider than Cortex-M0")
        self.build("fn main() -> u8 { loop {} }", error="no MIR run")
        self.build("fn main() -> u8 ensures { result ≡ 9 } { 8 }", error="postcondition")
        self.build("fn main(x: u8) -> u8 { let a = [1u8, 2]; a[x as usize] }",
                   "--input", "0", error="input 2: MIR fault")
        self.build("fn main(x: u8) -> u8 ensures { result ≡ x } { x & 127 }",
                   "--input", "0", error="postconditions")
        self.build("""fn sum(a:u8,b:u8,c:u8,d:u8,e:u8,f:u8,g:u8,h:u8,i:u8) -> u8 { a+b+c+d+e+f+g+h+i }
            fn main() -> u8 { sum(1,2,3,4,5,6,7,8,9) }""", error="eight arguments")
        self.assertFalse(self.out.exists())

    def test_kernel_rejects_bad_vectors_headers_and_dead_code(self):
        source = "fn main() -> u8 { 3 }"
        peak, count = self.check(source, 3)
        raw, words = self.firmware()
        elf = m0.elf32(raw)
        module = self.proof / firmware.MODULE

        def reject(failed, binary=raw, code=words, container=None):
            cert = m0.certificate(source.encode(), code, binary, container or m0.elf32(binary),
                                  3, count, peak)
            module.write_text(cert)
            with self.assertRaisesRegex(firmware.Error, failed):
                m0.antt(self.proof, "check", firmware.MODULE)

        # Keep ELF and binary consistent: the loader must actually check
        # the initial SP, Thumb bit, vector area, and complete halfwords.
        for i in [1, 4, 10, 191]:
            with self.subTest(vector=i):
                damaged = bytearray(raw)
                damaged[i] ^= 1
                reject("decoded", damaged)
        reject("decoded", raw[:-1])
        for i in [18, 24, 39, 60, 64, 76]:
            with self.subTest(header=i):
                damaged = bytearray(elf)
                damaged[i] ^= 1
                reject("segment", container=damaged)
        # Change an unreachable UDF to a self-loop throughout the image.
        # It still returns 3, but it is not the compiler's output anymore.
        self.assertEqual(words[-1], 0xde00)
        reject("emitted", raw[:-2] + b"\xfe\xe7", words[:-1] + [0xe7fe])

    def test_verify_and_budgets(self):
        source = """fn f(n: u8) -> u8 { n + 1 }
            fn main(x: u8) -> u8 { if x == 0 { 0 } else { f(x >> 1) } }"""
        peak, count = self.check(source, 0, "--input", "0")
        original = (self.out / "firmware.bin").read_bytes()
        self.build(source, "--input", "0", "--max-stack", str(peak), error="stack bound")
        self.build(source, "--input", "0", "--max-instructions", str(count),
                   error="instruction bound")
        self.assertEqual((self.out / "firmware.bin").read_bytes(), original)
        self.check(source, 128, "--input", "255", "--verify")
        (self.out / "firmware.bin").write_bytes(original[::-1])
        self.build(source, "--input", "0", "--verify", error="firmware.bin differs")

    def test_long_branches_and_split_stack_adjustment(self):
        # Enough code to put the loop's header and exit beyond B's range.
        # The retry must also widen the skips inside the divide routine.
        source = """fn sum(n: u8) -> u8 {
            let mut i = 0u8;
            let mut total = 0u8;
            while i < n {
                let items = [9u8; 100];
                total += items[i as usize] / 3;
                i += 1;
            }
            total
        }
        fn main() -> u8 { sum(2) }"""
        peak, count = self.check(source, 6)
        self.assertGreater(peak, 504)
        path = self.check_trace(6, peak, count)
        # A repeated backward jump outside B's range cannot be the
        # one-off call from main to sum.
        jumps = [a for (a, _), (b, _) in zip(path, path[1:]) if a + 4 > b + 2048]
        self.assertGreater(len(jumps), len(set(jumps)))

    def test_word_max_frame_and_distant_index(self):
        # The temporaries in the first arm put the second arm's index
        # beyond LDR's 1020-byte SP-relative range. Exercise both paths.
        steps = "t = t + 1; " * 39
        source = """fn main(x: u32) -> u8 {
            if x == 0 { let mut t = 0u8; STEPS return t; }
            let mut a: [u8; 40];
            let i = (x & 1) as usize;
            a[i] = (x >> 24) as u8;
            a[i]
        }""".replace("STEPS", steps)
        peak, count = self.check(source, 137, "--input32", "0x89abcdef")
        self.assertEqual(peak, 2040)
        self.check_raw_boot(137, peak, count, 0x89abcdef)
        self.check_raw_boot(39, peak, 3037, 0)
        self.build(source.replace("[u8; 40]", "[u8; 48]"), "--input32", "0",
                   error="frame exceeds 2040 bytes")

    def test_word_sample_independence_and_thumb_boot(self):
        source = (EXAMPLES / "high_byte.rt").read_text()
        self.check(source, 137, "--input32", "0x89abcdef")
        self.check_raw_boot(137, 72, 55, 0x89abcdef)
        self.check(source, 0, "--input32", "0x00ffffff", "--verify", "--no-cache")
        self.check_raw_boot(0, 72, 55, 0x00ffffff)
        for word in [0, 1, 0x01000000, 0x7fffffff, 0x80000000, 0xffffffff]:
            m0.emulate(self.out, word >> 24, word, 4)
        self.check((EXAMPLES / "rgb332.rt").read_text(), 245, "--input32", "0x00ffaa7f")
        self.check_raw_boot(245, 232, 152, 0x00ffaa7f)
        for rgb in [0, 0xff000000, 0x1f1f3f, 0x202040, 0xff0000, 0xff00, 0xff, 0xffffffff]:
            expected = (rgb >> 16 & 224) | (rgb >> 11 & 28) | (rgb >> 6 & 3)
            m0.emulate(self.out, expected, rgb, 4)

    def test_word_clamp_unselected_path(self):
        source = (EXAMPLES / "clamp.rt").read_text()
        self.check(source, 0, "--input32", "0")
        for x in [0, 1, 255, 256, 0xffffffff]:
            self.check_raw_boot(min(x, 255), 88, 71 if x < 256 else 70, x)
        # Damage only the path that the selected sample did not take.
        module = self.proof / firmware.MODULE
        original = module.read_text()
        changed = original.replace("Exit.report 57 88", "Exit.report 58 88")
        self.assertNotEqual(original, changed)
        module.write_text(changed)
        with self.assertRaisesRegex(firmware.Error, r"in `Path\d+\.machine`"):
            m0.antt(self.proof, "check", firmware.MODULE)

    def test_word_recursive_and_iterative_bounds(self):
        for name, peaks, counts in [
            ("byte_length", [192] * 5, [83, 154, 225, 296, 367]),
            ("recursive_length", [200, 328, 456, 584, 712], [98, 171, 244, 317, 390]),
        ]:
            with self.subTest(name=name):
                source = (EXAMPLES / f"{name}.rt").read_text()
                self.check(source, 0, "--input32", "0")
                self.check(source, 4, "--input32", "0xffffffff", "--verify",
                           "--max-stack", str(max(peaks)), "--max-instructions", str(max(counts)))
                for n, (peak, count) in enumerate(zip(peaks, counts)):
                    hi = (1 << (8 * n)) - 1
                    self.check_raw_boot(n, peak, count, hi)
                    if n:
                        m0.emulate(self.out, n, (hi >> 8) + 1, 4)
        self.build(source, "--input32", "0", "--max-stack", "711", error="stack bound 712")
        self.build(source, "--input32", "0", "--max-instructions", "389", error="instruction bound 390")
        module = self.proof / firmware.MODULE
        original = module.read_text()
        changed = original.replace("stack = 712", "stack = 711")
        self.assertNotEqual(original, changed)
        module.write_text(changed)
        with self.assertRaisesRegex(firmware.Error, "in `resources`"):
            m0.antt(self.proof, "check", firmware.MODULE)

    def test_word_crc_and_contrast(self):
        source = (EXAMPLES / "crc8_step.rt").read_text()
        self.check(source, 0, "--input32", "0")
        self.check_raw_boot(0, 304, 978, 0)
        crc = 0
        for data in b"123456789":
            packed = (crc << 8) | data
            crc ^= data
            for _ in range(8):
                crc = ((crc << 1) ^ (0x07 if crc & 0x80 else 0)) & 255
            m0.emulate(self.out, crc, 0xffee0000 | packed, 4)
        self.assertEqual(crc, 0xf4)
        self.check_raw_boot(crc, 304, 978, packed)

        source = (EXAMPLES / "contrast.rt").read_text()
        self.check(source, 130, "--input32", "0x80000000")
        for pixel in range(256):
            with self.subTest(pixel=pixel):
                expected = max(0, min(255, (pixel - 16) * 255 // 219))
                m0.emulate(self.out, expected, (pixel << 24) | 0xabcdef, 4)
        for pixel, expected, count in [(16, 0, 140), (17, 1, 638), (234, 253, 638), (235, 255, 168)]:
            self.check_raw_boot(expected, 376, count, pixel << 24)

    def test_word_divider_guard_and_selection(self):
        source = "fn main(x: u32) -> u8 { if x == 0 { 0 } else { (255u32 / x) as u8 } }"
        self.check(source, 0, "--input32", "0")
        for word in [0, 1, 2, 255, 256, 0x80000000, 0xffffffff]:
            self.check_raw_boot(255 // word if word else 0, 104, 503 if word else 69, word)
        module = self.proof / firmware.MODULE
        original = module.read_text()
        changed = original.replace("R.division false", "R.division true")
        self.assertNotEqual(changed, original)
        module.write_text(changed)
        with self.assertRaisesRegex(firmware.Error, r"in `Path\d+\.machine`"):
            m0.antt(self.proof, "check", firmware.MODULE, cold=True)

    def test_word_long_branch_and_split_frame(self):
        source = """fn main(x: u32) -> u8 {
            if x == 0 { 0 } else { let a = [7u8; 100]; a[99] }
        }"""
        self.check(source, 0, "--input32", "0")
        path = self.check_raw_boot(0, 528, 211, 0)
        self.assertTrue(any(b - a > 2048 for (a, _), (b, _) in zip(path, path[1:])))
        self.check_raw_boot(7, 528, 2166, 1)
