"""Shared driver for the reference compiler's checked firmware targets."""

from dataclasses import dataclass
from typing import Callable
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

from . import symbolic

RATTLE = Path(__file__).resolve().parent.parent
FUEL = 100_000
STEP_LIMIT = "10000000000"
MODULE = Path("src/Lib.antt")


@dataclass(frozen=True)
class Target:
    directory: Path
    library: str
    name: str
    machine: int
    base: int
    entry: int
    flags: int
    unit: str
    max_code: int
    stack: int
    alignment: int
    objcopy: Callable
    emulate: Callable
    vectors: bytes = b""
    word_walker: type[symbolic.Walk] | None = None


class Error(Exception):
    pass


def antt_command():
    local = RATTLE.parent / "antt/target/release/antt"
    exe = os.getenv("ANTT") or (str(local) if local.is_file() else shutil.which("antt"))
    if not exe:
        raise Error("build AnTT first: from antt/, cargo build --release --locked -p antt")
    return shutil.which(exe) or str(Path(exe).resolve())


def antt(target, work, command, *args, cold=False):
    env = os.environ.copy()
    env.setdefault("ANTT_CACHE_DIR", str(RATTLE / "build" / f"{target.directory.name}-cache"))
    proc = subprocess.run(
        [antt_command(), command, "--step-limit", STEP_LIMIT,
         *(["--no-cache"] if cold else []), *args],
        cwd=work, capture_output=True, encoding="utf-8", env=env,
    )
    if proc.returncode:
        raise Error(f"AnTT {command} failed:\n{proc.stderr}{proc.stdout}")
    return proc.stdout.strip()


def project(target, path, word=False):
    mounts = {target.library: target.directory, "RattleReference": RATTLE / "reference",
              "std": RATTLE / "antt/lib"}
    if word:
        mounts.update({"RattleLanguage": RATTLE / "logic/semantics/language",
                       "RattleMemory": RATTLE / "logic/semantics/memory",
                       "native": RATTLE / "antt/lib/native"})
    return json.dumps({
        "name": "CheckedFirmware",
        "mounts": {name: os.path.relpath(location, path) for name, location in mounts.items()},
        "native-extensions": ["nat", "char", "string"],
    }, indent=2) + "\n"


def numbers(values):
    # Untrusted text is data here, never interpolated as AnTT source.
    if not values:
        return "[]"
    rows = [", ".join(map(str, values[i:i + 12])) for i in range(0, len(values), 12)]
    return "[\n    " + ",\n    ".join(rows) + "\n  ]"


def inputs(source):
    return f"""from RattleReference.Prelude use List, Text, [], ℕ, ◌∷◌

abbrev pub source : Text
source = {numbers(source)}
"""


UNIT = r"(?:tt(?:\s*\{0\})?|record\s*\{\})"
ACCEPT = r"(?:\w+\.)*accepted\s+"
REFUSE = r"(?:\w+\.)*refused\s+"


def check_failure(text, prefix=""):
    failure = re.fullmatch(REFUSE + r"(.*)", text, re.S)
    if failure:
        reason = failure[1]
        detail = re.fullmatch(r'\((?:\w+\.)*invalid "(.*)"\)', reason)
        raise Error(prefix + (detail[1] if detail else reason))


def candidate(target, work, source, signature, sample):
    byte_input = signature == "byte_input"
    (work / MODULE).write_text(
        "from RattleReference.Prelude use Outcome\n"
        f"from {target.library}.Verify use survey\n"
        f"from {target.library}.Machine use Report\n"
        f"from {target.library}.Target use {signature}\n" + inputs(source) +
        "\nabbrev pub reply : Outcome ((List ℕ × List (Outcome (Report × Unit))) × Unit)\n"
        f"reply = survey {signature} source {FUEL} {sample} tt\n", encoding="utf-8",
    )
    reply = antt(target, work, "nf", "--whole", MODULE, "reply")
    check_failure(reply)
    match = re.fullmatch(
        ACCEPT + r"\(\(((?:\d+\s*∷\s*)+)\[\],\s*(.+)\s*∷\s*\[\]\),\s*" + UNIT + r"\)",
        reply, re.S,
    )
    if not match:
        raise Error(f"unexpected AnTT output: {reply[:120]} ... {reply[-80:]}")
    words = [int(n) for n in re.findall(r"\d+", match[1])]
    if len(words) * struct.calcsize(target.unit) > target.max_code or max(words) >= 2**(8 * struct.calcsize(target.unit)):
        raise Error("invalid instruction image")
    reports = []
    for i, item in enumerate(match[2].split("∷")):
        check_failure(item.strip(), f"input {i}: " if byte_input else "")
        row = re.fullmatch(
            ACCEPT + r"\(\((\d+),\s*(\d+),\s*(\d+)\),\s*" + UNIT + r"\)", item.strip(),
        )
        if not row:
            raise Error(f"unexpected AnTT report: {item[:120]}")
        status, count, peak = map(int, row.groups())
        if status > 255 or not 0 < count <= FUEL or peak > target.stack or peak % target.alignment:
            raise Error("invalid execution report")
        reports.append((status, count, peak))
    if len(reports) != (256 if byte_input else 1):
        raise Error("incomplete execution reports")
    return words, reports


def word_derivation(target, work, source, words):
    (work / MODULE).write_text(
        f"from {target.library}.Plan use Hint, plan\n"
        f"from {target.library}.Words use lower\n" + inputs(source) +
        "\nabbrev pub outline : List Hint\n"
        "outline = plan (lower source tt)\n", encoding="utf-8",
    )
    outline = antt(target, work, "nf", "--whole", MODULE, "outline")
    try:
        return symbolic.derivation(outline, words, target.library, target.word_walker)
    except symbolic.Unsupported as exc:
        raise Error(str(exc)) from exc


def bounds(reports, word_proof):
    if word_proof is not None:
        return word_proof.instructions, word_proof.stack
    return max(t for _, t, _ in reports), max(p for _, _, p in reports)


def execution_certificate(parameters, arguments, initial, report, witnessed, result=None, count=None):
    result = result or f"({report}).0"
    count = count or f"({report}).1"
    return f"""pub execution : {parameters}
    → (h : F.Checked image (start {initial}) {result})
      × (F.remaining (F.halting h) ≤ {count})
execution {arguments} = F.checked_run {initial} image {report} {witnessed}

pub safety : {parameters}
    → (t : State) (k : ℕ) → F.Prefix image (start {initial}) t k → advance image t ≢ none
safety {arguments} t k path = F.no_fault (F.halting (execution {arguments}).0) path

pub prefix_budget : {parameters}
    → (t : State) (k : ℕ) → F.Prefix image (start {initial}) t k → k < {count}
prefix_budget {arguments} t k path =
    omega (F.prefix_bound (F.halting (execution {arguments}).0) path, (execution {arguments}).1)

pub stack_safe : {parameters}
    → (t u : State) (k : ℕ) → F.Prefix image (start {initial}) t k
    → advance image t ≡ some (next u) → valid_sp u ≡ true
stack_safe {arguments} t u k path took = F.aligned (F.after_prefix (execution {arguments}).0 path) took

pub termination : {parameters}
    → (states : ℕ → State) → states 0 ≡ start {initial}
    → ((j : ℕ) → advance image (states j) ≡ some (next (states (suc j)))) → ⊥
termination {arguments} = F.no_infinite (F.halting (execution {arguments}).0)
"""


def certificate(target, source, words, raw, elf, status, count, peak, reports=None, word_proof=None):
    instructions, stack = bounds(reports or [(status, count, peak)], word_proof)
    imports = f"""from {target.library}.Frontend use lower
from {target.library}.Verify use agrees, generated, observed, permitted, refines, validate
from {target.library}.Source use result
from {target.library}.Machine use Initial, run
""" if reports is None else f"""from Prim.Native.Nat use ◌<◌
from {target.library}.Inputs use agrees, checked, generated, lower, permitted, refines, row, validate
from {target.library}.Machine use Initial, Report, supply
from RattleReference.Prelude use length, true
"""
    if word_proof is not None:
        imports = word_proof.imports
    common = (
        f"use {target.library}.Budget as B\n"
        f"use {target.library}.Contracts as K\n"
        f"use {target.library}.Refinement as F\n"
        "from Prim.Native.Nat use suc, ◌<◌, ◌≤◌\n"
        f"from {target.library}.Parsing use parser\n"
        f"from {target.library}.Loader use Boots, decode, payload, same_result\n"
        f"from {target.library}.Machine use State, advance, next, start, valid_sp\n" + imports +
        "from RattleReference.Prelude use accepted, none, some, true\n"
        "from std.Logic use ◌≢◌\n"
        "from std.Path use refl, subst, ◌≡◌\n" + inputs(source) + f"""
abbrev pub instructions : ℕ
instructions = {instructions}

abbrev pub stack : ℕ
stack = {stack}

abbrev pub image : List ℕ
image = {numbers(words)}

abbrev pub binary : List ℕ
binary = {numbers(raw)}

abbrev pub elf : List ℕ
elf = {numbers(elf)}

emitted : generated source ≡ accepted (image, tt)
unfolding parser
emitted = refl

segment : payload elf ≡ some binary
segment = refl

decoded : decode binary ≡ some image
decoded = refl

"""
    )
    if word_proof is not None:
        return common + word_proof.source + execution_certificate(
            "(s : Initial) (x : ℕ) → x < modulus", "s x hx", "(supply s x)",
            "(profile x)", "((valid.3 s x hx).1)")

    if reports is not None:
        rows = numbers(reports)
        return common + f"""abbrev pub table : List Report
table = {rows}

complete : length table ≡ 256
complete = refl

tested : (s : Initial) → checked source image binary elf table s ≡ true
unfolding parser
tested s = refl

pub valid : agrees source image binary elf table
valid = validate source image binary elf table emitted segment decoded complete tested

pub refinement : (s : Initial) (i : ℕ) → i < 256
    → (n : ℕ) → Boots elf (supply s i) n → permitted (lower source tt) i n
refinement = refines source image binary elf table valid

pub resources : (s : Initial) (i : ℕ) → i < 256
    → B.Ran instructions stack (supply s i) image (row table i)
resources s i h = ((valid.4 s i h).1, B.byte instructions stack table refl i h)

postconditions : K.checked source (λ i. (row table i).0) ≡ true
unfolding parser
postconditions = refl

pub contract : (i : ℕ) → i < 256 → K.Requires source i → K.Ensures source i (row table i).0
contract = K.all_bytes source (λ i. (row table i).0) postconditions

pub satisfies : (s : Initial) (i : ℕ) → i < 256
    → (n : ℕ) → K.Requires source i → Boots elf (supply s i) n → K.Ensures source i n
satisfies s i h n given other =
    subst (K.Ensures source i)
      (same_result {{elf = elf}} {{initial = supply s i}} (valid.4 s i h).2 other) (contract i h given)
""" + execution_certificate(
            "(s : Initial) (i : ℕ) → i < 256", "s i h", "(supply s i)",
            "(row table i)", "((valid.4 s i h).1)")

    return common + f"""ran : observed (lower source tt) ≡ some (result {status}, [])
unfolding parser
ran = refl

executed : (initial : Initial) → run initial image {count} ≡ some ({status}, {count}, {peak})
executed initial = refl

pub valid : agrees source image binary elf {status} {count} {peak}
valid = validate source image binary elf {status} {count} {peak} emitted ran segment decoded executed

pub refinement : (initial : Initial) (n : ℕ) → Boots elf initial n → permitted (lower source tt) n
refinement = refines source image binary elf {status} {count} {peak} valid

pub resources : (s : Initial) → B.Ran instructions stack s image ({status}, {count}, {peak})
resources s = (executed s, (omega, omega))

postcondition : K.satisfied (K.specification source) 0 {status} ≡ true
unfolding parser
postcondition = refl

pub contract : K.Requires source 0 → K.Ensures source 0 {status}
contract = K.fulfill source 0 {status} postcondition

pub satisfies : (s : Initial) (n : ℕ)
    → K.Requires source 0 → Boots elf s n → K.Ensures source 0 n
satisfies s n given other =
    subst (K.Ensures source 0) (same_result {{elf = elf}} {{initial = s}} (valid.5 s) other) (contract given)
""" + execution_certificate(
        "(s : Initial)", "s", "s", f"({status}, {count}, {peak})", "(executed s)", str(status), str(count))


def elf32(target, code):
    """Single RX load segment at reset; no interpreter, relocation, or runtime."""
    ident = b"\x7fELF\x01\x01\x01" + bytes(9)
    names = b"\0.text\0.shstrtab\0"
    offset = 96  # ELF32 header, one program header, padding to 16 bytes
    strings = offset + len(code)
    sections = (strings + len(names) + 3) & ~3
    header = struct.pack("<16sHH5I6H", ident, 2, target.machine, 1, target.entry, 52, sections, target.flags,
                         52, 32, 1, 40, 3, 2)
    load = struct.pack("<8I", 1, offset, target.base, target.base, len(code), len(code), 5, 16)
    text = struct.pack("<10I", 1, 1, 6, target.base, offset, len(code), 0, 0, 4, 0)
    shstrtab = struct.pack("<10I", 7, 3, 0, 0, strings, len(names), 0, 0, 1, 0)
    payload = (header + load).ljust(offset, b"\0") + code + names
    return payload.ljust(sections, b"\0") + bytes(40) + text + shstrtab


def publish(output, files, source):
    # Stage all data on the destination filesystem before replacing any file.
    # A full disk or a conflicting path must not truncate an earlier build.
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".firmware-", dir=output) as tmp:
        staged = Path(tmp)
        for name, contents in files.items():
            dest = output / name
            if dest.resolve() == source.resolve():
                raise Error(f"output would overwrite input: {dest}")
            if dest.parent.resolve() != dest.parent or dest.is_symlink():
                raise Error(f"refusing to publish through a symlink: {dest}")
            if dest.exists() and not dest.is_file():
                raise Error(f"expected a regular file: {dest}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            (staged / name).parent.mkdir(parents=True, exist_ok=True)
            (staged / name).write_bytes(contents)
        for name in files:
            (staged / name).replace(output / name)


def execute(target, args):
    source = args.source.read_bytes()
    output = args.output.resolve()
    with tempfile.TemporaryDirectory(prefix="firmware-") as tmp:
        work = Path(tmp)
        (work / "src").mkdir()
        byte_input = args.input is not None
        word_input = args.input32 is not None
        (work / "antt-project.json").write_text(project(target, work, word_input), encoding="utf-8")
        signature = "byte_input" if byte_input else "word_input" if word_input else "closed"
        words, reports = candidate(target, work, source, signature, args.input32 or 0)
        status, count, peak = reports[args.input if byte_input else 0]
        if args.expect is not None and status != args.expect:
            raise Error(f"expected main to return {args.expect}, MIR returned {status}")
        raw = target.vectors + struct.pack(f"<{len(words)}{target.unit}", *words)
        elf = elf32(target, raw)
        word_proof = word_derivation(target, work, source, words) if word_input else None
        instructions, stack = bounds(reports, word_proof)
        proof = certificate(target, source, words, raw, elf, status, count, peak,
                            reports if byte_input else None, word_proof)
        (work / MODULE).write_text(proof, encoding="utf-8")
        antt(target, work, "check", MODULE, cold=args.no_cache)
        if args.max_stack is not None and stack > args.max_stack:
            raise Error(f"certified stack bound {stack} exceeds --max-stack {args.max_stack}")
        budget = min(FUEL, args.max_instructions) if args.max_instructions is not None else FUEL
        if instructions > budget:
            raise Error(f"certified instruction bound {instructions} exceeds limit {budget}")
        (work / "firmware.elf").write_bytes(elf)
        subprocess.run([
            target.objcopy(), "-O", "binary", work / "firmware.elf", work / "extracted.bin",
        ], check=True)
        if (work / "extracted.bin").read_bytes() != raw:
            raise Error("ELF .text differs from the validated image")
        files = {
            "firmware.bin": raw, "firmware.elf": elf,
            "proof/antt-project.json": project(target, output / "proof", word_input).encode(),
            "proof/src/Lib.antt": proof.encode(),
        }
        if args.verify:
            for name, contents in files.items():
                if (output / name).read_bytes() != contents:
                    raise Error(f"{name} differs from the checked build")
        if args.run:
            target.emulate(work, status, args.input32 if word_input else args.input, 4 if word_input else 1)
        if not args.verify:
            publish(output, files, args.source)
        mode = f"all 256 inputs certified, input {args.input}, " if byte_input else ""
        if word_input:
            mode = f"all 2^32 inputs certified, input {args.input32:#010x}, "
        if word_input or byte_input:
            mode += f"bounds: {stack} stack bytes / {instructions} instructions; selected run: "
        print(f"{args.source}: {target.name}, {mode}{len(raw)} bytes, {peak} bytes of stack, "
              f"{count} instructions, MIR = model"
              f"{' = QEMU' if args.run else ''} = {status}; checked {output}")


def budget_limit(value):
    n = int(value, 0)
    if n < 0:
        raise argparse.ArgumentTypeError("budget must be nonnegative")
    return n


def expected_status(value):
    n = int(value, 0)
    if not 0 <= n <= 255:
        raise argparse.ArgumentTypeError("expected a u8 in 0..255")
    return n


def input_word(value):
    n = int(value, 0)
    if not 0 <= n < 2**32:
        raise argparse.ArgumentTypeError("expected a u32 in 0..4294967295")
    return n


def main(target, description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("source", type=Path, help="single .rt file with main returning u8")
    parser.add_argument("-o", "--output", type=Path, required=True, help="artifact directory")
    entry = parser.add_mutually_exclusive_group()
    entry.add_argument("--input", type=expected_status, metavar="U8",
                       help="certify every u8 input and select this byte for --expect and --run")
    parser.set_defaults(input32=None)
    if target.word_walker:
        entry.add_argument("--input32", type=input_word, metavar="U32",
                           help="prove a word program for every u32; select this word to run")
    parser.add_argument("--max-stack", type=budget_limit, metavar="BYTES",
                        help="require a certified stack bound for all inputs at or below this size")
    parser.add_argument("--max-instructions", type=budget_limit, metavar="COUNT",
                        help="limit the certified instruction bound for all inputs, including exit")
    parser.add_argument("--expect", type=expected_status, metavar="U8",
                        help="required return value of main (decimal or 0x-prefixed)")
    parser.add_argument("--run", action="store_true", help="also execute the ELF in QEMU")
    parser.add_argument("--verify", action="store_true", help="compare with existing files instead of writing")
    parser.add_argument("--no-cache", action="store_true", help="check the proof and all imports afresh")
    try:
        execute(target, parser.parse_args())
    except (Error, OSError, subprocess.SubprocessError) as problem:
        parser.exit(1, f"error: {problem}\n")
