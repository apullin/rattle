"""Generate proof terms from untrusted MIR hints, never from source text.

The driver proposes locals, concrete stack addresses, arithmetic bounds and
instruction counts. AnTT checks them against the linked MIR and loaded words.
"""

from dataclasses import dataclass, replace
import operator
import re
from textwrap import indent

IMPORTS = """from Prim.Native.Nat use bit_and, bit_or, bit_xor, ◌%◌, ◌*◌, ◌+◌, ◌-◌, ◌/◌, ◌<◌, ◌^◌
from RattleLanguage.Options use is_some
use RattleLanguage.Syntax as M
from RattleLanguage.Value use aggregate, bool, ptr, to_values, unit
from {library}.Aggregates use offset_by
from RattleMemory.Memory use pointer_into
use {library}.Aggregates as G
use {library}.Byte as Byte
use {library}.Calc as C
use {library}.Calls as D
use {library}.AggregateCalls as D2
use {library}.Exit as Exit
use {library}.Half as Half
use {library}.Index as Q
from {library}.Inputs use permitted
from {library}.Machine use Initial, Report, run, supply
use {library}.Invert as I
use {library}.Loop as L
use {library}.Main as P
use {library}.Route as R
use {library}.Storage as A
use {library}.Trace as T
from {library}.Word use bit, modulus, word
from {library}.Words use Certified, agrees, generated, lower, refines, split, validate
from native.Bits use bit_and_comm, bit_and-two-pow-sub-one
from std.Bool use Bool, cond, false, not, true
"""

WORDS = 2**32
MAX_PATHS = 32
MAX_STATEMENTS = 2048
MAX_ITERATIONS = 100
MAX_CALLS = 32
COMPARISONS = {"eq", "ne", "lt", "gt", "le", "ge"}
REVERSE = dict(eq="eq", ne="ne", lt="gt", gt="lt", le="ge", ge="le")
COMPLEMENT = dict(eq="ne", ne="eq", lt="ge", ge="lt", le="gt", gt="le")
SLOTS = {"storage": "u32_slot", "byte_storage": "u8_slot", "bool_storage": "bool_slot",
         "unit_storage": "unit_slot", "never_storage": "unit_slot", "pointer_storage": "pointer_slot"}
KINDS = ("u32_slot", "u8_slot", "bool_slot", "unit_slot", "pointer_slot")
SCOPES = {"routine", "direct", "begin_block", "repeat_loop"} | set(SLOTS)
SCOPES |= {"known", "array_shape", "composite_shape", "variant_shape", "field_shape", "at", "member",
           "item", "writing", "reading", "pointing", "reading_tag", "constructing", "choosing", "fallback"}
ARITIES = {
    **dict.fromkeys(("variant_shape", "case_arm", "fallback"), 0),
    **dict.fromkeys(("scalar_shape", "array_shape", "field_shape", "at", "item", "writing",
                     "reading", "pointing", "region", "reading_tag", "tag_none", "untagged", "choosing",
                     "key_hint"), 1),
    **dict.fromkeys(("known", "composite_shape", "member", "constructing", "repeated", "tagging", "tag_shape",
                     "tag_case", "size_literal", "size_narrow", "size_widen"), 2),
    "extracting": 4,
}
BINARY = {"mask", "combine", "toggle", "plus", "minus", "times", "divide", "remainder", "shl", "shr"}


class Unsupported(ValueError):
    pass


@dataclass(frozen=True)
class Value:
    name: str
    cap: int  # Exclusive upper bound
    constant: int | None = None
    minimum: int = 0
    loads: int = 0
    kind: str = "u32"
    encoded: str | None = None
    predicate: str | None = None
    condition: str | None = None  # Same boolean, expressed without proof parameters.
    pointer: str | None = None
    address: tuple | None = None
    shape: "Shape | None" = None
    fields: tuple = ()
    variant: int = 0
    cell: str | None = None
    raw: bool = False
    packed: str | None = None

    def scalar(self):
        if self.kind == "u32":
            return f"A.wide {self.name}.n (C.small {self.name})"
        if self.kind == "u8":
            return f"A.octet {self.name}.n (C.octet {self.name} omega)"
        if self.kind == "bool":
            return f"A.flag {self.predicate}"
        if self.kind == "unit":
            return "A.empty"
        if self.kind == "pointer":
            return f"A.pointer {self.pointer} omega omega"
        raise Unsupported(f"unsupported scalar type {self.kind}")

    def representation(self):
        if self.encoded:
            return self.encoded
        return f"(Exit.from_word {self.loads} {self.name}.n (C.small {self.name}))"

    def as_cell(self):
        if self.kind == "pointer" and self.raw:
            return f"(G.raw_pointer {self.pointer} omega)"
        if self.kind == "aggregate":
            if self.cell is None:
                raise Unsupported("aggregate value needs a layout certificate")
            return self.cell
        if self.kind == "u16":
            return f"(Half.cell {self.name}.n (Half.small {self.name} omega))"
        return f"(G.of_scalar ({self.scalar()}))"

    def semantic(self):
        return f"({self.as_cell()}).v"

    def copied_bytes(self):
        if self.kind == "aggregate":
            return replace(self, fields=tuple(v.copied_bytes() for v in self.fields))
        if self.kind == "pointer":
            return self
        if self.kind in {"u8", "bool"}:
            encoded = f"(Exit.byte_store {self.representation()} (C.octet {self.name} omega))"
        elif self.kind == "unit":
            return self
        elif self.kind == "u16":
            packed = f"(Half.copy_pack {self.packed})" if self.packed else (
                f"(Half.pack {self.representation()} (Half.small {self.name} omega))")
            return replace(self, packed=packed, encoded=f"(Half.unpack {packed})")
        else:
            packed = f"(Exit.copy_pack {self.packed})" if self.packed else f"(Exit.pack {self.representation()})"
            return replace(self, packed=packed, encoded=f"(Exit.unpack {packed})")
        return replace(self, encoded=encoded)

    def loaded(self):
        if self.kind == "aggregate":
            return self.copied_bytes()
        if self.kind == "pointer":
            return self
        if self.kind == "u8" or self.encoded:
            return replace(self, encoded=f"(Exit.read {self.representation()})", packed=None)
        return replace(self, loads=self.loads + 1, packed=None)

    def register(self):
        if self.encoded:
            return f"(Exit.loaded {self.encoded})"
        return f"(R.normalize {self.loads + 1} {self.name}.n (C.small {self.name}))"


def hints(outline):
    fields = outline.split("∷")
    if fields.pop().strip() != "[]":
        raise Unsupported("unexpected MIR plan")
    for field in fields:
        match = re.fullmatch(r"(?:\w+\.Plan\.)?([a-z_]+)((?:\s+\d+)*)", field.strip())
        if not match:
            raise Unsupported("unexpected MIR hint")
        op, args = match.groups()
        args = tuple(map(int, args.split()))
        if op in ARITIES:
            arity = ARITIES[op]
        elif op in BINARY | COMPARISONS | {"address"}:
            arity = 3
        elif op in {"direct", "never_storage", "save", "widen", "fetch", "literal", "signed",
                    "octet", "halfword", "copy", "narrow", "predicate", "boolean", "invert",
                    "to_half", "from_half"}:
            arity = 2
        elif op in {"entry", "routine", "argument", "storage", "unit_storage", "byte_storage",
                    "bool_storage", "pointer_storage", "unit_literal", "finish", "guard", "leave"}:
            arity = 1
        elif op in {"begin_block", "close", "unsupported", "repeat_loop", "addressable"}:
            arity = 0
        else:
            raise Unsupported("unknown MIR hint")
        if len(args) != arity:
            raise Unsupported("malformed MIR hint")
        yield op, args


def calculate(op, a, b, ordered):
    """Choose a range rule, its proof arguments and a readable result term."""
    x, y = a.name, b.name
    if op == "mask":
        return min(a.cap, b.cap), "", f"bit_and {x} {y}"
    if op in {"combine", "toggle"}:
        width = (max(a.cap, b.cap) - 1).bit_length()
        fn = "bit_or" if op == "combine" else "bit_xor"
        return 2**width, f" {width} omega omega omega", f"{fn} {x} {y}"
    if op in {"shr", "shl"}:
        if b.cap > 32:
            raise Unsupported("cannot prove shift count in 0..31")
        count = f"(omega {y}.below)"
        if op == "shr":
            cap = ((a.cap - 1) >> b.minimum) + 1
            bound = f"(C.shift_bound {x}.cap {y}.n {cap} {b.minimum} grind_qf omega)"
            return cap, f" {cap} {count} {bound} omega", f"{x} / 2 ^ {y}"
        return WORDS, f" {count}", f"{x} * 2 ^ {y} % modulus"
    if op in {"divide", "remainder"}:
        if not b.minimum:
            raise Unsupported("cannot prove a positive divisor")
        if op == "divide":
            cap = (a.cap - 1) // b.minimum + 1
            bound = f"(C.scale {x}.cap {y}.n {cap} {b.minimum} grind_qf omega)"
            return cap, f" {cap} grind_qf {bound} omega", f"{x} / {y}"
        return b.cap - 1, " grind_qf", f"{x} % {y}"
    if op == "plus":
        cap = a.cap + b.cap - 1
        term = f"{x} + {y}"
    elif op == "times":
        cap = (a.cap - 1) * (b.cap - 1) + 1
        term = f"{x} * {y}"
    else:
        if a.minimum < b.cap - 1 and x != y and (y, x) not in ordered:
            raise Unsupported(f"cannot establish {a.kind} subtraction without underflow")
        return a.cap - b.minimum, f" {b.minimum} grind_qf (grind_qf {b.name}.below)", f"{x} - {y}"
    if cap > WORDS:
        raise Unsupported(f"cannot establish u32 {op} without overflow")
    return cap, " omega", term


@dataclass(frozen=True)
class Statement:
    op: str
    args: tuple
    parts: tuple


def parse(outline):
    """Restore the block structure of Plan.body, including skipped suffixes."""
    stream = iter(hints(outline))

    def body(nested):
        result = []
        for op, args in stream:
            if op == "close":
                if nested:
                    return result
                raise Unsupported("unmatched MIR scope")
            count = 2 if op in {"guard", "region", "case_arm"} else int(op in SCOPES)
            result.append(Statement(op, args, tuple(body(True) for _ in range(count))))
        if nested:
            raise Unsupported("unterminated MIR scope")
        return result

    program = body(False)
    addressed = bool(program and program[0].op == "addressable")
    if addressed:
        program = program[1:]
    if not program or program[0].op != "entry" or any(s.op != "routine" for s in program[1:]):
        raise Unsupported("expected a linked word program")
    return program[0].args[0], {s.args[0]: s.parts[0] for s in program[1:]}, addressed


@dataclass(frozen=True)
class Shape:
    kind: str
    size: int
    align: int
    variants: tuple = ()  # Each variant has (byte offset, child shape) fields.
    tag: tuple = (0, 0)
    tags: tuple = ()
    untagged: int | None = None
    raw: bool = False


def shape_of(parts):
    if len(parts) != 1:
        raise Unsupported("malformed MIR layout hint")
    stmt, = parts
    if stmt.op == "unsupported":
        return None
    if stmt.op == "scalar_shape":
        code, = stmt.args
        kinds = (("u32", 4, 4), ("u8", 1, 1), ("bool", 1, 1), ("unit", 0, 1),
                 ("pointer", 4, 4), ("pointer", 4, 4), ("u16", 2, 2))
        if not 0 <= code < len(kinds):
            raise Unsupported("unknown scalar layout")
        return Shape(*kinds[code], raw=code == 5)
    if stmt.op == "array_shape":
        count, = stmt.args
        element = shape_of(stmt.parts[0])
        if element is None or count * element.size >= 2048 or count > 2048:
            raise Unsupported("unsupported array layout")
        return Shape("aggregate", count * element.size, element.align,
                     (tuple((i * element.size, element) for i in range(count)),))
    if stmt.op == "composite_shape":
        size, align = stmt.args
        variants, tags, tag, untagged = [], {}, (0, 0), None
        for part in stmt.parts[0]:
            if part.op == "variant_shape":
                members = []
                for field in part.parts[0]:
                    if field.op != "field_shape":
                        raise Unsupported("unsupported composite field")
                    child = shape_of(field.parts[0])
                    if child is None:
                        raise Unsupported("unsupported composite field type")
                    members.append((field.args[0], child))
                variants.append(tuple(members))
            elif part.op == "tag_shape":
                tag = part.args
            elif part.op in {"tag_case", "tag_none"}:
                tags[part.args[0]] = part.args[1] if part.op == "tag_case" else None
            elif part.op == "untagged":
                untagged, = part.args
            else:
                raise Unsupported("unsupported composite layout")
        return Shape("aggregate", size, align, tuple(variants), tag,
                     tuple(tags.get(i) for i in range(len(variants))), untagged)
    raise Unsupported("unexpected MIR layout hint")


def guards(functions):
    """Follow the uses of conditions back to comparisons, across direct calls.

    Other comparisons can stay symbolic, e.g. a predicate cast to a byte.
    This overapproximation only guides proof search; it is not trusted.
    """
    links, needed = {}, set()

    def visit(fid, body):
        for stmt in body:
            if stmt.op == "guard":
                needed.add((fid, stmt.args[0]))
            if stmt.op in {"fetch", "save", "copy", "invert"}:
                i, j = stmt.args
                links.setdefault((fid, i), set()).add((fid, j))
            if stmt.op in {"writing", "reading", "pointing"}:
                place = stmt.parts[0]
                if len(place) == 1 and place[0].op == "at":
                    i, j = stmt.args[0], place[0].args[0]
                    if stmt.op == "writing":
                        i, j = j, i
                    links.setdefault((fid, i), set()).add((fid, j))
            if stmt.op == "direct":
                dst, target = stmt.args
                called = functions.get(target)
                if called and called[-1].op == "finish":
                    links.setdefault((fid, dst), set()).add((target, called[-1].args[0]))
                for i, arg in enumerate(stmt.parts[0]):
                    if arg.op == "argument":
                        links.setdefault((target, i), set()).add((fid, arg.args[0]))
            for inner in stmt.parts:
                visit(fid, inner)

    for fid, body in functions.items():
        visit(fid, body)
    pending = list(needed)
    while pending:
        for key in links.get(pending.pop(), set()) - needed:
            needed.add(key)
            pending.append(key)
    return needed


class Walk:
    """Target hints for the steps between MIR operations.

    Follow the image and yield (instruction count, code index) at each
    selected operation. Counts, operands, and destinations are all checked
    by the kernel against the loaded code; this is not another emulator.
    """
    def __init__(self, words):
        self.words = words
        self.decisions = []
        self.count = self.peak = 0
        self.instructions = self.follow()


class Split(Exception):
    """Request two proofs of the same program, one under each hypothesis."""


class Builder:
    def __init__(self, walk, decisions, functions, guard_locals, addressed=False):
        self.types = {fid: {s.args[0]: shape_of(s.parts[0]) for s in body if s.op == "known"}
                      for fid, body in functions.items()}
        self.plain_types = {fid: {s.args[0] for s in body if s.op == "known" and s.args[1] == 1}
                            for fid, body in functions.items()}
        self.functions = {fid: [s for s in body if s.op != "known"] for fid, body in functions.items()}
        self.fid = None
        self.addressed = addressed
        self.guards = guard_locals
        self.callers = []
        self.env = "e"
        self.values = {0: Value("v0", WORDS, loads=1)}
        self.pointers = {}
        self.memory = {}
        self.locations = {}
        self.tags = {}
        self.allocations = 0
        self.decisions = decisions
        self.chosen = 0
        self.ordered = set()
        self.statements = 0
        self.walk = walk
        self.instructions = self.walk.instructions
        self.executed = 0
        self.path = "(R.boot image (supply s x))"
        self.route = []
        self.math = ["  abbrev v0 : C.Number", "  v0 = C.input x hx"]
        self.contract_lemmas = []
        self.indices = 0
        self.answer = ["    let v0 = x in"]
        self.steps = ["    let m = P.extract (P.lookup (lower source tt)) found in",
                      "    let e = P.env m in", "    let initial = P.start x in"]
        self.state = "initial"
        self.serial = 0

    def bind(self, expr, annotation=""):
        self.serial += 1
        name = f"s{self.serial}"
        self.steps.append(f"    let {name}{annotation} = {expr} in")
        return name

    def step(self, expr, at=None, early=None):
        action = f"T.Action {self.env} {at or self.state} (some {early})" if early is not None else (
            f"T.Step {self.env} {at or self.state}")
        name = self.bind(expr, f" : {action}")
        self.state = name + ".post"
        return name, None

    def trace(self, body, source):
        # 'source' is a projection from the linked function, used only to
        # recover skipped MIR. The complete reconstructed body must match.
        previous = []
        for stmt in body:
            name, depth = self.statement(stmt, source)
            source = f"(T.tail {source})"
            if depth is not None:
                trail = f"(T.stop {name} {source})"
                break
            previous.append(name)
        else:
            trail = f"(T.empty {self.env} {self.state})"
            depth = None
        for first in reversed(previous):
            trail = f"(T.then_do {first} {trail})"
        return trail, depth

    def statement(self, stmt, source):
        self.statements += 1
        if self.statements > MAX_STATEMENTS:
            raise Unsupported(f"word proof exceeds {MAX_STATEMENTS} MIR statements on one path")
        op, args = stmt.op, stmt.args
        start = self.state
        if op == "direct":
            return self.call(stmt)
        if op == "leave":
            name, _ = self.step(f"T.leave {self.env} {start} {args[0]}", early=args[0])
            return name, args[0]
        if op == "guard":
            test = self.values[args[0]].predicate
            if test not in {"true", "false"}:
                raise Unsupported("expected a boolean guard")
            self.walk.decisions.append(test == "true")
            parts = [f"(T.arm {b} {source})" for b in ("true", "false")]
            index = int(test == "false")
            parts[index], depth = self.trace(stmt.parts[index], parts[index])
            result = self.bind(parts[index])
            parts[index] = result + ".body"
            name, _ = self.step(f"T.branch {self.env} {start} {args[0]} {test} {result} "
                                f"{parts[0]} {parts[1]} refl refl", at=start, early=depth)
            return name, depth
        if op == "begin_block":
            trail, depth = self.trace(stmt.parts[0], f"(T.inside {source})")
            outward = depth - 1 if depth else None
            name, _ = self.step(f"T.block {self.env} {start} {trail}", at=start, early=outward)
            return name, outward
        if op == "choosing":
            i, = args
            value = self.values[i]
            if value.constant is None:
                raise Unsupported("switch needs a constant selector on each proved word path")
            chosen = None
            for part in stmt.parts[0]:
                if part.op == "case_arm":
                    keys = [key.args[0] for key in part.parts[0] if key.op == "key_hint"]
                    for key in keys:
                        self.walk.decisions.append(value.constant != key)
                        if value.constant == key:
                            chosen = part.parts[1]
                            break
                    if chosen is not None:
                        break
                elif part.op == "fallback":
                    chosen = part.parts[0]
                    break
                else:
                    raise Unsupported("malformed switch arms")
            if chosen is None:
                raise Unsupported("switch has no matching arm")
            arms = f"(G.arms_at {source})"
            trace, depth = self.trace(chosen, f"(G.selected {arms} {value.constant})")
            trace = self.bind(trace)
            name, _ = self.step(f"G.switch {self.env} {start} {i} {value.constant} {value.as_cell()} "
                                f"{arms} {trace} refl refl refl", at=start, early=depth)
            return name, depth
        if op == "region":
            slot, = args
            shape = shape_of(stmt.parts[0])
            if shape is None:
                raise Unsupported("unsupported addressable storage type")
            index = self.allocations
            self.allocations += 1
            ptr = self.bind(f"pointer_into {index} {(index + 1) * 4096}")
            self.pointers[slot] = ptr
            self.locations[ptr] = (ptr, 0)
            ty = f"(G.storage_type {source})"
            self.state = self.bind(f"G.opened {self.env} {start} {ty} {slot} {ptr}")
            trail, depth = self.trace(stmt.parts[1], f"(T.inside {source})")
            name, _ = self.step(f"G.slot {self.env} {start} {ty} {slot} {ptr} {trail} "
                                "refl refl (refl, refl) refl (refl, refl)", at=start, early=depth)
            return name, depth
        if op in SLOTS:
            slot = args[0]
            kind = SLOTS[op]
            ty = f"(M.generic {args[1]})" if op == "never_storage" else f"(A.ty A.{kind})"
            index = self.allocations
            self.allocations += 1
            ptr = self.bind(f"pointer_into {index} {(index + 1) * 4096}")
            self.pointers[slot] = ptr
            self.locations[ptr] = (ptr, 0)
            self.state = self.bind(f"T.opened {self.env} {start} A.{kind} {slot} {ptr}")
            trail, depth = self.trace(stmt.parts[0], f"(T.inside {source})")
            name, _ = self.step(f"T.slot {self.env} {start} A.{kind} {ty} {slot} {ptr} {trail} "
                                "refl refl (refl, refl) refl (refl, refl)", at=start, early=depth)
            return name, depth
        if op == "repeat_loop":
            rounds = []
            for _ in range(MAX_ITERATIONS):
                before = self.state
                trail, depth = self.trace(stmt.parts[0], f"(T.inside {source})")
                if depth:
                    last = self.bind(f"L.done {self.env} {before} {trail}")
                    for frame, earlier in reversed(rounds):
                        last = self.bind(f"L.more {self.env} {frame} {earlier} {last} refl refl refl")
                    self.state = last + ".post"
                    return last, depth - 1
                rounds.append((before, self.bind(trail)))
            raise Unsupported(f"word proof cannot establish loop exit within {MAX_ITERATIONS} iterations")
        if op in {"unsupported", "finish"}:
            raise Unsupported(f"unsupported word MIR statement: {op}")
        if op in {"writing", "reading", "pointing", "reading_tag", "constructing", "repeated",
                  "extracting", "tagging", "size_literal"}:
            return self.aggregate(stmt, source)
        return self.emit(op, args, source)

    @staticmethod
    def equal_bytes(size):
        proof = "tt"
        for _ in range(size):
            proof = f"(refl, {proof})"
        return proof

    def layout(self, i):
        shape = self.types[self.fid].get(i)
        if shape is None:
            raise Unsupported("unsupported symbolic value layout")
        return shape

    def typed_cell(self, value, i):
        if value.kind == "pointer":
            value = replace(value, raw=self.layout(i).raw)
        cell = value.as_cell()
        if i in self.plain_types[self.fid]:
            return cell
        return f"(G.retype {self.env}.base (G.type_at {self.env} {i}) {cell} refl)"

    def location(self, p):
        return self.locations.get(p, (p, 0))

    def index(self, local, count):
        original = value = self.values[local]
        if value.constant is not None:
            return value.constant, "refl", None
        if value.kind != "u32" or value.cap > count:
            raise Unsupported("cannot prove array index in bounds for every word input")
        # Split the proof on the index, without adding branches to the image.
        # Every possible value still needs its MIR and target certificate.
        while value.minimum + 1 < value.cap:
            n = value.minimum
            name = self.number(str(n), f"C.literal {n} omega")
            test, _ = self.condition("eq", value, Value(name, n + 1, n, minimum=n))
            value = self.values[local]
            if test == "true":
                break
        n = value.minimum
        equation = f"index{self.indices}"
        self.indices += 1
        self.math.extend(["", f"  {equation} : {original.name}.n ≡ {n}",
                          f"  {equation} = grind_qf ({value.name}.below)"])
        self.contract_lemmas.append(equation)
        return n, equation, original

    def canonical_index(self, value, n, equation, count, pc):
        arrived, reg = self.walk.index_load(count, pc)
        if arrived < self.executed:
            raise Unsupported("array index load precedes the current target cursor")
        before, after = f"beforeindex{self.indices}", f"afterindex{self.indices}"
        self.route.extend([
            f"    let {before} = R.forward {self.path} {arrived - self.executed} refl in",
            f"    let {after} = Q.canonical {before} {reg} {n} refl",
            f"      (Q.same {before}.cursor {reg} {value.name}.n {n} {value.register()} {equation}) in",
        ])
        self.executed = arrived
        self.path = after

    def locate(self, node, at):
        if len(node) != 1:
            raise Unsupported("malformed MIR place")
        stmt, = node
        if stmt.op == "at":
            i, = stmt.args
            p = self.pointers.get(i)
            if p is None:
                p = self.values[i].pointer
            shape = shape_of(stmt.parts[0])
            if p is None or shape is None:
                raise Unsupported("unsupported borrowed value")
            return p, shape, None
        parent = f"(Q.parent {at})"
        p, shape, located = self.locate(stmt.parts[0], parent)
        equation, dynamic = "refl", None
        if stmt.op == "member":
            variant, index = stmt.args
        elif stmt.op == "item":
            variant = 0
            if shape.kind != "aggregate" or not shape.variants:
                raise Unsupported("array index requires an aggregate layout")
            index, equation, dynamic = self.index(stmt.args[0], len(shape.variants[0]))
            # These are the actual multiply and add used to locate the
            # element. R.forward checks them with the intervening code.
            count, pc = next(self.instructions)
            if dynamic is not None:
                self.canonical_index(dynamic, index, equation, count, pc)
            next(self.instructions)
        else:
            raise Unsupported("unsupported MIR place")
        if shape.kind != "aggregate" or not 0 <= variant < len(shape.variants):
            raise Unsupported("unknown aggregate variant")
        if not 0 <= index < len(shape.variants[variant]):
            raise Unsupported("array or field index is out of bounds on a word path")
        offset, child = shape.variants[variant][index]
        root, earlier = self.location(p)
        moved = self.bind(f"offset_by {p} {offset}")
        self.locations[moved] = (root, earlier + offset)
        if located is not None or dynamic is not None:
            own = f"(G.own {self.env}.base (Q.place_type {self.env}.base {at}))"
            here = located or "(λ next. refl)"
            prefix = f"{self.env}.base {self.state}.locals {parent}"
            if stmt.op == "member":
                container = f"(G.own {self.env}.base (Q.place_type {self.env}.base {parent}))"
                located = (f"(Q.field {prefix} {variant} {index} {p} {container} {moved} {own} "
                           f"{here} (λ next. refl))")
            else:
                value = dynamic or self.values[stmt.args[0]]
                source = (f"(Q.read_index {self.env}.base {self.state}.locals {stmt.args[0]} "
                          f"{value.name}.n {index} refl {equation})")
                located = (f"(Q.item {prefix} {stmt.args[0]} {index} {p} {own} "
                           f"{len(shape.variants[0])} {moved} {own} {source} {here} (λ next. refl))")
        return moved, child, located

    def stored(self, value):
        if value.kind == "aggregate":
            return value.copied_bytes()
        if self.addressed and value.kind in {"u8", "bool"}:
            return value.copied_bytes()
        if self.addressed and value.kind == "u16":
            packed = f"(Half.store {value.representation()} (Half.small {value.name} omega))"
            return replace(value, packed=packed, encoded=f"(Half.unpack {packed})")
        return value.loaded()

    def store_memory(self, p, shape, value):
        root, offset = self.location(p)

        def put_at(at, own, v):
            if own.kind != v.kind:
                raise Unsupported("stored value does not match its MIR layout")
            if v.kind == "aggregate":
                # An aggregate and its first field can start at the same
                # address. A nested enum's tag belongs to its own layout.
                if len(own.variants) != 1:
                    self.tags[root, at, own] = v.variant
                for (shift, child), field in zip(own.variants[v.variant], v.fields, strict=True):
                    put_at(at + shift, child, field)
            elif v.kind != "unit":  # A zero-sized field occupies no bytes.
                self.memory[root, at] = v

        put_at(offset, shape, value)

    def load_memory(self, p, shape):
        root, offset = self.location(p)

        def get_at(at, own):
            if own.kind == "aggregate":
                variant = 0 if len(own.variants) == 1 else self.tags.get((root, at, own))
                if variant is None:
                    raise Unsupported("read of uninitialized aggregate tag")
                fields = tuple(get_at(at + shift, child) for shift, child in own.variants[variant])
                return Value("", 1, kind="aggregate", shape=own, fields=fields, variant=variant)
            if own.kind == "unit":
                return Value("", 1, kind="unit")
            value = self.memory[root, at]
            if value.kind != own.kind:
                raise Unsupported("read does not match its MIR storage type")
            return value

        return get_at(offset, shape)

    def make_aggregate(self, i, shape, variant, fields, ty=None):
        if not 0 <= variant < len(shape.variants) or len(fields) != len(shape.variants[variant]):
            raise Unsupported("aggregate constructor does not match its MIR shape")
        ty = ty or f"(G.type_at {self.env} {i})"
        fields = tuple(
            self.make_aggregate(i, child, v.variant, v.fields,
                                f"(G.field_type {self.env}.base {ty} {variant} {index})")
            if v.kind == "aggregate" and v.cell is None else v
            for index, ((_, child), v) in enumerate(zip(shape.variants[variant], fields, strict=True))
        )
        members = [f"record {{ offset = {shift}; cell = {v.as_cell()}; }}"
                   for (shift, _), v in zip(shape.variants[variant], fields, strict=True)]
        members = "[ " + ", ".join(members) + " ]" if members else "[]"
        cell = self.bind(f"G.assemble {self.env}.base {ty} {variant}\n"
                         f"      {members} refl refl refl refl refl")
        return Value("", 1, kind="aggregate", shape=shape, fields=fields, variant=variant, cell=cell)

    def tag_path(self, shape, variant):
        for _ in range(shape.tag[1]):
            next(self.instructions)  # OR for each tag byte, checked by R.forward.
        for i, tag in enumerate(shape.tags):
            if tag is None:
                continue
            self.walk.decisions.append(i != variant)
            if i == variant:
                break

    def aggregate(self, stmt, source):
        op, args = stmt.op, stmt.args
        evaluated = "refl"
        if op in {"writing", "reading", "pointing", "reading_tag"}:
            i, = args
            at = f"(Q.place_of {source})"
            p, shape, located = self.locate(stmt.parts[0], at)
            if op == "writing":
                value = self.values[i]
                cell = value.as_cell()
                self.store_memory(p, shape, self.stored(value))
                return self.step(f"G.save {self.env} {self.state} (G.place_at {source}) {i} {p} {cell} "
                                 f"refl {located or '(λ next. refl)'} refl refl (refl, refl)")
            if op == "pointing":
                value = Value(p, WORDS, kind="pointer", pointer=p, address=self.location(p),
                              raw=self.layout(i).raw)
                self.pointers[i] = p
                self.values[i] = value
                proof = (f"(Q.points {self.env}.base {self.state}.locals {at} {p} "
                         f"(G.own {self.env}.base (Q.place_type {self.env}.base {at})) {located})"
                         if located else "refl")
                return self.step(f"G.set {self.env} {self.state} {i} (G.rhs {source}) {self.typed_cell(value, i)} "
                                 f"refl refl refl {proof} refl")
            value = self.load_memory(p, shape)
            if op == "reading_tag":
                self.tag_path(shape, value.variant)
                name = self.number(str(value.variant), f"C.literal {value.variant} omega")
                result = Value(name, value.variant + 1, value.variant, minimum=value.variant)
                self.values[i] = result
                start, size = shape.tag
                at = self.bind(f"offset_by {p} {start}")
                place = f"(Q.place_of {source})"
                proof = (f"(Q.tags {self.env}.base {self.state}.locals {place} {p} "
                         f"(G.own {self.env}.base (Q.place_type {self.env}.base {place})) _ {located} refl)"
                         if located else "refl")
                return self.step(f"G.read_value {self.env} {self.state} {i} (G.rhs {source}) "
                                 f"{self.typed_cell(result, i)} {at} {size} (G.tag_align {size}) _ "
                                 f"refl refl refl {proof} refl (refl, refl) refl")
            if value.kind == "aggregate":
                value = self.make_aggregate(i, shape, value.variant, value.fields)
            if value.kind == "pointer":
                value = replace(value, raw=self.layout(i).raw)
            self.values[i] = value.loaded()
            if value.kind == "pointer":
                self.pointers[i] = value.pointer
            cell = self.typed_cell(value, i)
            same = f"(G.agree {shape.size} _ _ {self.equal_bytes(shape.size)})"
            proof = (f"(Q.loads {self.env}.base {self.state}.locals {at} {p} {cell} {located} refl refl)"
                     if located else "refl")
            return self.step(f"G.fetch {self.env} {self.state} {i} (G.load_place (G.rhs {source})) "
                             f"{p} {cell} refl refl refl {proof} (refl, refl) {same}")
        if op == "size_literal":
            i, j = args
            name = self.number(str(j), f"C.literal {j} omega")
            value = Value(name, j + 1, j, minimum=j)
            self.values[i] = value
        elif op in {"constructing", "repeated"}:
            i, j = args
            shape = self.layout(i)
            if op == "constructing":
                variant = j
                fields = tuple(self.values[a.args[0]] for a in stmt.parts[0] if a.op == "argument")
                if len(fields) != len(stmt.parts[0]):
                    raise Unsupported("aggregate operands must be locals")
            else:
                variant = 0
                fields = (self.values[j],) * len(shape.variants[0])
                evaluated = (f"(G.repeated_value {self.env}.base {self.state}.locals {j} "
                             f"(G.repeat_type (G.rhs {source})) {len(fields)} "
                             f"{self.values[j].as_cell()} refl refl refl)")
            value = self.make_aggregate(i, shape, variant, fields)
            self.values[i] = replace(value, fields=tuple(self.stored(v) for v in value.fields))
        elif op == "extracting":
            i, j, variant, index = args
            source_value = self.values[j]
            if source_value.variant != variant:
                raise Unsupported("field extracted from an inactive enum variant")
            value = source_value.fields[index]
            self.values[i] = value.loaded()
        elif op == "tagging":
            i, j = args
            source_value = self.values[j]
            self.tag_path(source_value.shape, source_value.variant)
            name = self.number(str(source_value.variant), f"C.literal {source_value.variant} omega")
            value = Value(name, source_value.variant + 1, source_value.variant, minimum=source_value.variant)
            self.values[i] = value
        else:
            raise Unsupported(f"unsupported aggregate statement: {op}")
        return self.step(f"G.set {self.env} {self.state} {i} (G.rhs {source}) {self.typed_cell(value, i)} "
                         f"refl refl refl {evaluated} refl")

    def call(self, stmt):
        dst, fid = stmt.args
        args = stmt.parts[0]
        if any(arg.op != "argument" for arg in args):
            raise Unsupported("expected direct arguments in locals")
        if len(self.callers) >= MAX_CALLS:
            raise Unsupported(f"word proof exceeded {MAX_CALLS} nested calls")
        indices = [a.args[0] for a in args]
        operands = "[ " + ", ".join(f"M.copy {i}" for i in indices) + " ]" if indices else "[]"
        actual = [self.values[i] for i in indices]
        start = self.state
        callee = self.bind(f"P.extract (P.lookup_id m.app {fid}) refl")
        cells = [f"(G.retype {callee}.base (G.type_at (P.env {callee}) {i}) {v.as_cell()} refl)"
                 for i, v in enumerate(actual)]
        params = "[ " + ", ".join(cells) + " ]" if actual else "[]"
        params = self.bind(params, " : List G.Cell")
        self.callers.append((self.env, self.values, self.pointers, self.memory, self.guard_locals, self.fid))
        self.env = self.bind(f"P.env {callee}")
        self.state = self.bind(f"P.frame (D2.values {params}) {start}.world")
        self.values = {i: v.loaded() for i, v in enumerate(actual)}
        self.pointers = {i: v.pointer for i, v in enumerate(actual) if v.kind == "pointer"}
        # A callee sees the same MIR memory, including its caller's borrowed
        # values. Stores through &mut must remain visible after it returns.
        trace, local, result = self.function(fid, callee)
        self.env, self.values, self.pointers, self.memory, self.guard_locals, self.fid = self.callers.pop()
        out = self.bind(f"G.retype {callee}.base {callee}.f.result {result.as_cell()} refl")
        returned = self.bind(
            f"D2.returns {callee} {fid} {params} {start}.world {out} {trace} {local}\n"
            f"      (refl, refl, refl, refl, D2.accepted {callee}.base {params} {self.equal_bytes(len(actual))}, "
            f"G.typed {callee}.base {out} refl, refl, refl, refl)")
        self.values[dst] = result.loaded()
        if result.kind == "pointer":
            self.pointers[dst] = result.pointer
        caller_out = self.bind(f"G.retype {self.env}.base (G.type_at {self.env} {dst}) {out} refl")
        return self.step(f"D2.direct {self.env} {start} {dst} {fid} {operands} {params} {caller_out} "
                         f"{trace}.post.world refl refl refl refl refl {returned} refl", at=start)

    def number(self, expr, proof):
        name = f"v{len(self.answer)}"
        self.math.extend(["", f"  abbrev {name} : C.Number", f"  {name} = {proof}"])
        self.answer.append(f"    let {name} : ℕ = {expr} in")
        return name

    def operation(self, i, j, k, calc, a, b, proof, source):
        result = self.values[i]
        if i in self.plain_types[self.fid] and j in self.plain_types[self.fid]:
            return self.step(f"T.operation {self.env} {self.state} {i} {j} {k} {calc}.op ({a.scalar()}) "
                             f"M.{b.kind} {b.name}.n ({result.scalar()}) refl refl refl refl {proof}")
        ty = f"(G.input_type (G.rhs {source}))"
        typed = f"(G.typed {self.env}.base (G.retype {self.env}.base {ty} {a.as_cell()} refl) refl)"
        return self.step(f"G.operation {self.env} {self.state} {i} {j} {k} {calc}.op {ty} {a.as_cell()} "
                         f"M.{b.kind} {b.name}.n {self.typed_cell(result, i)} refl refl refl {typed} refl refl {proof}")

    def small_result(self, op, a, b, raw):
        x, y, n = a.name, b.name, raw.name
        prefix, bound_rule, limit, width = (("Byte", "C.octet", 256, 8) if a.kind == "u8" else
                                           ("Half", "Half.small", 65536, 16))
        if op in {"shl", "shr"} and b.cap > width:
            label = "byte" if a.kind == "u8" else "halfword"
            raise Unsupported(f"cannot prove {label} shift count in 0..{width - 1}")
        if op == "shl":
            # R.apply produces the 32-bit shift. The immediately following
            # narrowing instruction keeps just the low byte, as required by the MIR shift.
            base = f"({x}.n * 2 ^ {y}.n)"
            name = self.number(f"{x} * 2 ^ {y} % {limit}", f"{prefix}.low {base}")
            constant = None if raw.constant is None else raw.constant % limit
            value = Value(name, limit, constant, kind=a.kind, encoded=f"({prefix}.truncate {base})")
        else:
            if raw.cap > limit:
                raise Unsupported(f"cannot establish {a.kind} {op} without overflow")
            term = f"({prefix}.extend {n}.n ({bound_rule} {n} omega))"
            value = replace(raw, kind=a.kind, encoded=term)
        bound = f"({bound_rule} {n} omega)"
        if op in {"shl", "shr"}:
            reason = f"(omega {y}.below)"
        elif op in {"mask", "combine", "toggle"}:
            reason = f"({bound_rule} {x} omega) ({bound_rule} {y} omega) {bound}"
        elif op == "minus":
            reason = f"(grind_qf {y}.below) {bound}"
        elif op == "divide":
            reason = f"grind_qf {bound}"
        elif op == "remainder":
            reason = f"grind_qf ({bound_rule} {x} omega)"
        else:
            reason = bound
        return value, f"({prefix}.{op} {x}.n {y}.n {reason})"

    def binary(self, op, i, j, k, source):
        a, b = self.values[j], self.values[k]
        if op == "mask":
            for mask, other in ((b, a), (a, b)):
                if mask.constant is not None and (mask.constant + 1) & mask.constant == 0:
                    width = mask.constant.bit_length()
                    self.contract_lemmas.append(f"bit_and-two-pow-sub-one {width} {other.name}.n")
                    if mask is a:
                        self.contract_lemmas.append(f"bit_and_comm {a.name}.n {b.name}.n")
        cap, extra, expr = calculate(op, a, b, self.ordered)
        calc = f"c{len(self.answer)}"
        self.math.extend(["", f"  abbrev {calc} : C.Calculation {a.name} {b.name}",
                          f"  {calc} = C.{op} {a.name} {b.name}{extra}"])
        name = self.number(expr, f"{calc}.value")
        constant = None
        if a.constant is not None and b.constant is not None:
            fn = {"mask": operator.and_, "combine": operator.or_, "toggle": operator.xor,
                  "plus": operator.add, "minus": operator.sub, "times": operator.mul,
                  "divide": operator.floordiv, "remainder": operator.mod,
                  "shl": operator.lshift, "shr": operator.rshift}
            constant = fn[op](a.constant, b.constant) % WORDS
        if constant is not None and cap != constant + 1:  # The kernel reduces the operation.
            name = self.number(name, f"C.literal {constant} omega")
            cap = constant + 1
        raw = Value(name, cap, constant, minimum=constant or 0)
        if a.kind in {"u8", "u16"}:
            self.values[i], proof = self.small_result(op, a, b, raw)
        else:
            self.values[i], proof = raw, f"{calc}.correct"
        args = f"{a.name}.n {b.name}.n {name}.n"
        step = self.operation(i, j, k, calc, a, b, proof, source)

        count, pc = next(self.instructions)
        inst, loaded, length = self.walk.binary(op, count, pc)
        start, end = f"before{calc}", f"after{calc}"
        self.route.extend([
            f"    let {start} = R.forward {self.path} {count - self.executed} refl in",
            f"    let {end} = R.apply {start} {calc}.op {inst} {args} refl {loaded}",
            f"        {a.register()} {b.register()}",
            f"        (C.small {a.name}) (C.small {b.name}) (C.small {name}) {calc}.correct refl in",
        ])
        self.executed = count + length
        self.path = end

        return step

    def condition(self, op, a, b):
        term = f"C.{op} {a.name} {b.name}"
        if a.constant is not None and b.constant is not None:
            return str(getattr(operator, op)(a.constant, b.constant)).lower(), "refl"
        # A proved disjoint range or singleton can decide a later loop
        # guard. The comparison still executes in both the MIR and the ELF.
        if op in {"eq", "ne"}:
            known = a.cap <= b.minimum or b.cap <= a.minimum or (
                a.minimum + 1 == a.cap and b.minimum + 1 == b.cap)
        else:
            compare = getattr(operator, op)
            known = compare(a.minimum, b.cap - 1) == compare(a.cap - 1, b.minimum)
        if known or a.name == b.name:
            result = getattr(operator, op)(a.minimum, b.minimum)
            return str(result).lower(), f"(grind_qf ({a.name}.below, {b.name}.below))"
        if self.chosen == len(self.decisions):
            raise Split("\n".join(self.answer + ["    " + term]))
        guard, result = self.decisions[self.chosen]
        self.chosen += 1
        proof = f"h{guard}"
        # Use the comparison as a range fact for every alias of its operand,
        # including values subsequently reloaded through a stack address.
        for x, y, relation in [(a, b, op), (b, a, REVERSE[op])]:
            if not result:
                relation = COMPLEMENT[relation]
            if relation in {"lt", "le", "eq"}:
                self.ordered.add((x.name, y.name))
            if y.constant is None:
                continue
            limit, minimum = x.cap, x.minimum
            if relation in {"lt", "le", "eq"}:
                limit = min(limit, y.constant + int(relation != "lt"))
            if relation in {"gt", "ge", "eq"}:
                minimum = max(minimum, y.constant + int(relation == "gt"))
            if relation == "ne" and y.constant == minimum:
                minimum += 1
            if relation == "ne" and y.constant + 1 == limit:
                limit -= 1
            name = x.name
            if limit < x.cap:
                name = self.number(name, f"C.tighten {name} {limit} (grind_qf {name}.below) omega")
            # A callee can establish bounds for an argument still live in
            # the caller (e.g. if fits(x) { x as u8 }).
            tables = [self.memory, self.values]
            for _, values, _, memory, _, _ in self.callers:
                tables.extend((values, memory))
            for table in tables:
                for i, v in table.items():
                    if v.name == x.name:
                        table[i] = replace(v, name=name, cap=limit, minimum=minimum)
        return str(result).lower(), proof

    def compare(self, op, i, j, k, source):
        a, b = self.values[j], self.values[k]
        calc = f"c{len(self.answer)}"
        self.math.extend(["", f"  abbrev {calc} : C.Comparison {a.name} {b.name}",
                          f"  {calc} = C.compare_{op} {a.name} {b.name}"])
        test, proof = f"{calc}.test", f"{calc}.correct"
        condition = f"(C.{op} {a.name} {b.name})"
        if i in self.guard_locals or self.addressed:
            test, reason = self.condition(op, a, b)
            if reason.startswith("(grind_qf"):
                self.math.extend(["", f"  fixed{calc} : {calc}.test ≡ {test}",
                                  f"  fixed{calc} = {reason}"])
                reason = f"fixed{calc}"
            proof = f"(C.decide {calc} {test} {reason})"
            condition = test
        name = self.number(f"bit {condition}", f"C.flag {test}")
        self.values[i] = Value(name, 2, kind="bool", predicate=test, condition=condition,
                               encoded=f"(Exit.predicate {test})")
        args = f"{a.name}.n {b.name}.n {test}"
        step = self.operation(i, j, k, calc, a, b, proof, source)

        count, pc = next(self.instructions)
        instructions, loaded, length = self.walk.comparison(op, test, count, pc)
        start, end = f"before{calc}", f"after{calc}"
        self.route.extend([
            f"    let {start} = R.forward {self.path} {count - self.executed} refl in",
            f"    let {end} = R.compare {start} {calc}.op {instructions} {args} refl {loaded}",
            f"        {a.register()} {b.register()}",
            f"        (C.small {a.name}) (C.small {b.name}) {proof} refl in",
        ])
        self.executed = count + length
        self.path = end
        return step

    def invert(self, i, j, source):
        v = self.values[j]
        if v.kind == "bool":
            pred = {"true": "false", "false": "true"}.get(v.predicate, f"(not {v.predicate})")
            condition = f"(not {v.condition})"
            name = self.number(f"bit {condition}", f"C.flag {pred}")
            value = Value(name, 2, kind="bool", predicate=pred, condition=condition,
                          encoded=f"(I.flag {v.predicate} {v.representation()})")
            proof = "refl"
        else:
            byte = v.kind == "u8"
            limit = 256 if byte else 65536 if v.kind == "u16" else WORDS
            name = self.number(f"{limit - 1} - {v.name}", f"I.flipped {limit} {v.name}.n omega omega")
            if byte:
                encoding = f"(I.narrow {v.representation()} (C.octet {v.name} omega))"
                proof = f"(I.octet {v.name}.n (C.octet {v.name} omega))"
            elif v.kind == "u16":
                encoding = f"(Half.invert {v.representation()} (Half.small {v.name} omega))"
                proof = f"(Half.inverted {v.name}.n (Half.small {v.name} omega))"
            else:
                encoding = f"(I.invert {v.representation()})"
                proof = f"(I.wide {v.name}.n (C.small {v.name}))"
            value = Value(name, limit, kind=v.kind, encoded=encoding)
        self.values[i] = value
        ty = f"(G.input_type (G.rhs {source}))"
        typed = f"(G.typed {self.env}.base (G.retype {self.env}.base {ty} {v.as_cell()} refl) refl)"
        return self.step(f"G.invert {self.env} {self.state} {i} {j} {ty} {v.as_cell()} "
                         f"{self.typed_cell(value, i)} refl refl refl {typed} {proof}")

    def cast(self, i, j, value, normalized, proof, source):
        input = self.values[j]
        self.values[i] = value
        ty = f"(G.input_type (G.rhs {source}))"
        typed = f"(G.typed {self.env}.base (G.retype {self.env}.base {ty} {input.as_cell()} refl) refl)"
        return self.step(f"G.cast {self.env} {self.state} {i} {j} {ty} (G.type_at {self.env} {i}) "
                         f"{normalized} {input.as_cell()} {self.typed_cell(value, i)} "
                         f"refl refl refl refl refl {typed} {proof}")

    def emit(self, op, args, source):
        if op == "address":
            i, j, k = args
            if not 0 <= k < len(KINDS):
                raise Unsupported("unknown borrowed scalar type")
            p = self.pointers[j]
            self.values[i] = Value(p, WORDS, kind="pointer", pointer=p)
            self.pointers[i] = p
            return self.step(f"T.address {self.env} {self.state} {i} {j} {p} A.{KINDS[k]} "
                             f"refl refl (A.typed {self.env}.base ({self.values[i].scalar()}))")
        if op == "invert":
            return self.invert(*args, source)
        if op in COMPARISONS:
            return self.compare(op, *args, source)
        if op in BINARY:
            return self.binary(op, *args, source)
        if op == "unit_literal":
            self.values[args[0]] = Value("", 1, kind="unit")
            return self.step(f"T.unit_literal {self.env} {self.state} {args[0]} refl")

        i, j = args
        args = f"{self.env} {self.state} {i} {j}"
        if op == "boolean":
            test = "true" if j else "false"
            name = self.number(str(j), f"C.flag {test}")
            self.values[i] = Value(name, 2, j, kind="bool", predicate=test, condition=test,
                                   encoded=f"(Exit.predicate {test})")
            return self.step(f"T.boolean {args} {test} refl refl")
        if op in {"literal", "signed", "octet", "halfword"}:
            kind = {"literal": "u32", "signed": "i32", "octet": "u8", "halfword": "u16"}[op]
            name = self.number(str(j), f"C.literal {j} omega")
            self.values[i] = Value(name, j + 1, j, minimum=j, kind=kind)
            return self.step(f"T.literal {args} M.{kind} refl refl refl")
        elif op == "save":
            v = self.values[j]
            stored = v.loaded()
            if self.addressed and v.kind in {"u8", "bool"}:
                stored = replace(v, encoded=f"(Exit.byte_store {v.representation()} (C.octet {v.name} omega))")
            if v.kind != "unit":
                self.memory[self.location(self.pointers[i])] = stored
            return self.step(f"T.save {args} {self.pointers[i]} ({v.scalar()}) refl refl (refl, refl)")
        elif op == "fetch":
            v = self.load_memory(self.pointers[j], self.layout(i))
            self.values[i] = v.loaded()
            if v.kind == "pointer":
                self.pointers[i] = v.pointer
            agree = {"u32": "(A.agree _ _ refl refl refl refl)", "unit": "(A.agree_empty _ _)",
                     "pointer": "(A.agree _ _ refl refl refl refl)"}
            same = agree.get(v.kind, "(A.agree_one _ _ refl)")
            return self.step(f"T.fetch {args} {self.pointers[j]} ({v.scalar()}) refl refl (refl, refl) {same}")
        elif op in {"widen", "size_widen", "from_half"}:
            v = self.values[j]
            value = replace(v.loaded(), kind="u32")
            proof = "refl" if v.kind == "bool" else (
                f"(G.cast_wide M.{v.kind} {v.name}.n (C.small {v.name}))")
            return self.cast(i, j, value, "(M.int M.u32)", proof, source)
        elif op == "to_half":
            v = self.values[j]
            if v.kind not in {"u8", "u16", "u32", "bool"}:
                raise Unsupported("u16 casts need an unsigned integer or boolean")
            if v.cap > 65536:
                raise Unsupported(f"cannot prove u16 cast for all words: upper bound is {v.cap - 1}")
            value = replace(v, kind="u16", encoded=f"(Half.narrow {v.representation()} (Half.small {v.name} omega))")
            proof = "refl" if v.kind == "bool" else (
                f"(Half.cast M.{v.kind} {v.name}.n (Half.small {v.name} omega))")
            return self.cast(i, j, value, "(M.int M.u16)", proof, source)
        elif op == "predicate":
            v = self.values[j]
            if v.predicate is None:
                raise Unsupported("expected a comparison before the boolean cast")
            value = replace(v, kind="u8", encoded=f"(Exit.narrow {v.representation()} (C.octet {v.name} omega))")
            return self.cast(i, j, value, "(M.int M.u8)", "refl", source)
        elif op in {"narrow", "size_narrow"}:
            v = self.values[j]
            if v.cap > 256:
                raise Unsupported(f"cannot prove u8 cast for all words: upper bound is {v.cap - 1}")
            value = replace(v, kind="u8", encoded=f"(Exit.narrow {v.representation()} (C.octet {v.name} omega))")
            proof = f"(G.cast_octet M.{v.kind} {v.name}.n (C.octet {v.name} omega))"
            return self.cast(i, j, value, "(M.int M.u8)", proof, source)
        else:
            v = self.values.get(j)
            if v is None and j in self.pointers:
                p = self.pointers[j]
                v = Value(p, WORDS, kind="pointer", pointer=p)
            if v is None:
                raise KeyError(j)
            if v.kind == "aggregate":
                self.values[i] = v.copied_bytes()
                return self.step(f"G.set {self.env} {self.state} {i} (G.rhs {source}) {v.as_cell()} "
                                 "refl refl refl refl refl")
            if v.kind == "pointer":
                self.values[i] = replace(v, raw=self.layout(i).raw)
                self.pointers[i] = v.pointer
                return self.step(f"G.set {self.env} {self.state} {i} (G.rhs {source}) "
                                 f"{self.typed_cell(v, i)} refl refl refl refl refl")
            if v.kind == "bool":
                encoding = f"(Exit.mask_bit {v.representation()} (C.is_bit {v.predicate}))"
                self.values[i] = replace(v, encoded=encoding)
                return self.step(f"G.set {self.env} {self.state} {i} (G.rhs {source}) {self.typed_cell(v, i)} "
                                 "refl refl refl refl refl")
            if v.kind == "unit":
                self.values[i] = v
                return self.step(f"G.set {self.env} {self.state} {i} (G.rhs {source}) {self.typed_cell(v, i)} "
                                 "refl refl refl refl refl")
            if v.kind == "u8":
                self.values[i] = replace(v, encoded=f"(Exit.narrow {v.representation()} (C.octet {v.name} omega))")
            elif v.kind == "u16":
                self.values[i] = replace(v, packed=None,
                                         encoded=f"(Half.narrow {v.representation()} (Half.small {v.name} omega))")
            else:
                self.values[i] = v.loaded()
            if i in self.plain_types[self.fid] and j in self.plain_types[self.fid]:
                return self.step(f"T.copy {args} ({v.scalar()}).v (A.ty ({v.scalar()}).kind) "
                                 f"refl refl (A.typed {self.env}.base ({v.scalar()}))")
            return self.step(f"G.set {self.env} {self.state} {i} (G.rhs {source}) {self.typed_cell(v, i)} "
                             "refl refl refl refl refl")

    def function(self, fid, frame):
        body = self.functions[fid]
        self.fid = fid
        self.guard_locals = {i for f, i in self.guards if f == fid}
        if len(body) != 2 or body[0].op != "begin_block" or body[1].op != "finish":
            raise Unsupported("expected a function ending in a return")
        trace, depth = self.statement(body[0], f"{frame}.f.body")
        local, = body[1].args
        if depth is not None:
            raise Unsupported("exit beyond the outer function block")
        return trace, local, self.values[local]

    def finish(self, entry):
        trace, local, v = self.function(entry, "m")
        if v.kind != "u8" or next(self.instructions, None) is not None:
            raise Unsupported("expected a word program returning one byte")
        count, peak = self.walk.count, self.walk.peak
        self.zero = v.constant == 0
        self.steps.extend([
            f"    P.sound m x {v.name}.n hx (C.octet {v.name} omega) {trace} {local}",
            "      (lower source tt) refl (refl, refl, refl, refl, refl, refl, refl, refl, refl, refl, refl)",
        ])
        returned = f"(Exit.read {v.representation()}).same"
        self.route.extend([
            f"    let last = R.forward {self.path} {count - self.executed} refl in",
            f"    let h = C.octet {v.name} omega in",
            f"    Exit.returns last {v.name}.n h refl ({returned}) refl",
        ])
        self.answer.append(f"    {v.name}")
        answer, math, source, target = ("\n".join(xs) for xs in
                                        [self.answer, self.math, self.steps, self.route])
        requires = "".join(f" (h{g} : {g} x ≡ {str(b).lower()})" for g, b in self.decisions)
        contract_facts = ", ".join(
            [f"C.octet {v.name} omega"] +
            [name + ".below" for name in re.findall(r"abbrev (v\d+) : C.Number", math)] +
            self.contract_lemmas)
        return f"""abbrev pub answer : ℕ → ℕ
answer x =
{answer}

abbrev pub profile : ℕ → Report
profile x = Exit.report {count} {peak} (answer x)

mod _ (x : ℕ) (hx : x < modulus){requires} where
{math}

  mir : permitted (lower source tt) x (answer x)
  unfolding parser
  mir =
{source}

  machine : (s : Initial) → run (supply s x) image (Exit.cost (answer x) + {count})
      ≡ some (profile x)
  machine s =
{target}

  pub certified : Certified source image x (profile x)
  certified = (mir, machine)

  pub contract : K.Requires source x → K.Ensures source x (answer x)
  unfolding parser
  contract given = grind_qf ({contract_facts})
"""


@dataclass(frozen=True)
class Proof:
    imports: str
    source: str
    instructions: int
    stack: int


def derivation(outline, words, library, walker):
    entry, functions, addressed = parse(outline)
    guard_locals = guards(functions)
    limits = []
    parts = ["""found : is_some (P.lookup (lower source tt)) ≡ true
unfolding parser
found = refl
"""]

    paths = 1

    def explore(decisions):
        nonlocal paths
        try:
            builder = Builder(walker(words), decisions, functions, guard_locals, addressed)
            leaf = builder.finish(entry)
        except Split as branch:
            paths += 1
            if paths > MAX_PATHS:
                raise Unsupported(f"word proof exceeds {MAX_PATHS} symbolic paths") from None
            condition = branch.args[0]
        except (KeyError, StopIteration):
            raise Unsupported("cannot construct a word proof for this MIR") from None
        else:
            count, peak = builder.walk.count, builder.walk.peak
            scope = f"Path{len(parts)}" if decisions else ""
            answer = scope + ".answer" if scope else "answer"
            maximum, bound = builder.walk.budget(count, peak, builder.zero, answer)
            limits.append((maximum, peak))
            if not decisions:
                parts.append(leaf)
                return "profile", "certified", bound, "contract"
            parts.append(f"pub mod {scope} where\n" + indent(leaf, "  "))
            return f"{scope}.profile", f"{scope}.certified", bound, f"{scope}.contract"

        guard = f"g{len(parts)}"
        parts.append(f"abbrev pub {guard} : ℕ → Bool\n{guard} x =\n{condition}\n")
        left, left_proof, left_bound, left_contract = explore(decisions + [(guard, True)])
        right, right_proof, right_bound, right_contract = explore(decisions + [(guard, False)])
        suffix = guard if decisions else ""
        profile, proof = "profile" + suffix, "certified" + suffix
        contract = "contract" + suffix
        requires = "".join(f"{g} x ≡ {str(b).lower()} → " for g, b in decisions)
        args = "".join(f" h{g}" for g, b in decisions)
        parts.append(f"""abbrev pub {profile} : ℕ → Report
{profile} x = cond ({guard} x) ({left} x) ({right} x)

{proof} : (x : ℕ) → x < modulus → {requires}Certified source image x ({profile} x)
{proof} x hx{args} =
    split {{P = Certified source image x}} ({guard} x) ({left} x) ({right} x)
      ({left_proof} x hx{args}) ({right_proof} x hx{args})

pub {contract} : (x : ℕ) → x < modulus → {requires}
    K.Requires source x → K.Ensures source x ({profile} x).0
{contract} x hx{args} given =
    split {{P = λ r. K.Ensures source x r.0}} ({guard} x) ({left} x) ({right} x)
      (λ choice. {left_contract} x hx{args} choice given)
      (λ choice. {right_contract} x hx{args} choice given)
""")
        if not decisions:
            parts.append("abbrev pub answer : ℕ → ℕ\nanswer x = (profile x).0\n")
        bound = (f"(B.choose instructions stack ({guard} x) ({left} x) ({right} x)\n"
                 f"      {left_bound} {right_bound})")
        return profile, proof, bound, contract

    _, _, bound, _ = explore([])
    parts.append("""pub valid : agrees source image binary elf profile
valid = validate source image binary elf profile emitted segment decoded certified

pub correct_answer : (s : Initial) (x : ℕ) → x < modulus
    → permitted (lower source tt) x (answer x) × Boots elf (supply s x) (answer x)
correct_answer s x h = ((valid.3 s x h).0, (valid.3 s x h).2)

pub refinement : (s : Initial) (x : ℕ) → x < modulus
    → (n : ℕ) → Boots elf (supply s x) n → permitted (lower source tt) x n
refinement = refines source image binary elf profile valid

pub satisfies : (s : Initial) (x : ℕ) → x < modulus
    → (n : ℕ) → K.Requires source x → Boots elf (supply s x) n → K.Ensures source x n
satisfies s x h n given other =
    subst (K.Ensures source x)
      (same_result {elf = elf} {initial = supply s x} (valid.3 s x h).2 other) (contract x h given)
""")
    parts.append(f"""pub resources : (s : Initial) (x : ℕ) → x < modulus
    → B.Ran instructions stack (supply s x) image (profile x)
resources s x h = ((valid.3 s x h).1,
    {bound})
""")
    return Proof(IMPORTS.format(library=library), "\n".join(parts), max(c for c, _ in limits), max(p for _, p in limits))
