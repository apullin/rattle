"""Replay the AnTT experiment with the GDB stub of a local QEMU child."""

import select
import struct
import subprocess
from typing import NamedTuple

from embedded.firmware import Error

STACK = 512
MEM = struct.Struct("<4BIIB")  # slots, head, tail, out


class Layout(NamedTuple):
    queue: int
    stop: int
    push: int
    pop: int
    first_bad: int
    total: int
    create: int


class Debugger:
    """The small subset of GDB remote packets used in this experiment."""

    def __init__(self, qemu, elf, layout):
        self.layout = layout
        self.proc = subprocess.Popen(
            [*qemu, "-kernel", elf, "-S", "-gdb", "stdio"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
        )

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.proc.terminate()
        try:
            self.proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.communicate()

    def packet(self, command):
        payload = command.encode()
        self.proc.stdin.write(b"$%s#%02x" % (payload, sum(payload) & 255))
        data = bytearray()
        while b"#" not in data or data.index(b"#") + 3 > len(data):
            if not select.select([self.proc.stdout], [], [], 5)[0]:
                raise Error(f"QEMU timed out on {command[:24]}")
            block = self.proc.stdout.read(8192)
            if not block:
                raise Error(f"QEMU exited: {self.proc.stderr.read().decode()[:500]}")
            data.extend(block)
        body = data[2:-3]
        if not data.startswith(b"+$") or data[-3:] != b"#%02x" % (sum(body) & 255):
            raise Error(f"invalid QEMU response: {data[:100]!r}")
        self.proc.stdin.write(b"+")
        return body.decode()

    def put(self, command):
        response = self.packet(command)
        if response != "OK":
            raise Error(f"QEMU rejected {command[:24]}: {response}")

    def registers(self):
        return self.regs.unpack(bytes.fromhex(self.packet("g")))

    def restore(self, registers):
        self.put("G" + self.regs.pack(*registers).hex())

    def returned(self, registers, top):
        if (registers[self.pc], registers[self.sp]) != (self.layout.stop, top):
            raise Error(f"wrong return PC or stack: {registers[self.pc]:#x}, {registers[self.sp]:#x}")
        return registers[self.result]

    def read(self, address, size):
        return bytes.fromhex(self.packet(f"m{address:x},{size:x}"))

    def write(self, address, data):
        self.put(f"M{address:x},{len(data):x}:" + data.hex())

    def resume(self, step=False):
        response = self.packet("s" if step else "c")
        if not response.startswith(("T05", "S05")):
            raise Error(f"unexpected QEMU stop: {response}")
        return self.registers()


class RV32(Debugger):
    regs = struct.Struct("<33I")  # x0..x31, pc
    pc, sp, result, width = 32, 2, 10, 4

    def enter(self, top, pc, arg):
        regs = [0] * 33
        regs[1], regs[2], regs[10], regs[11], regs[32] = self.layout.stop, top, self.layout.queue, arg, pc
        self.restore(regs)


class Thumb(Debugger):
    # Preserve xPSR when resuming, including flags between a CMP and a branch.
    regs = struct.Struct("<17I")  # r0..r15, xPSR
    pc, sp, result, width = 15, 13, 0, 2

    def enter(self, top, pc, arg):
        regs = [0] * 17
        regs[0], regs[1], regs[13], regs[14] = self.layout.queue, arg, top, self.layout.stop + 1
        regs[15], regs[16] = pc, 0x01000000  # Thumb state
        self.restore(regs)


def warm(g, expected):
    """Reach the demo state using the compiled queue API."""
    layout = g.layout

    def call(pc, arg, result):
        g.enter(layout.queue, pc, arg)
        if g.returned(g.resume(), layout.queue) != result:
            raise Error(f"unexpected warm-up result at {pc:#x}")

    call(layout.create, 0, layout.queue)
    for _ in range(4):
        call(layout.push, 0xa5, 1)
        call(layout.pop, layout.queue + 12, 1)
        if g.read(layout.queue + 12, 1) != b"\xa5":
            raise Error("wrong byte popped during warm-up")
    g.write(layout.queue + 12, bytes([99]))
    if g.read(layout.queue, MEM.size) != expected:
        raise Error("warm-up did not reach the expected empty queue")


def interrupt(g, pushing):
    """Use single steps for A's prefixes; stop B and A's suffix on return."""
    queue = g.layout.queue
    a, b = (g.layout.push, 12), (g.layout.pop, queue + 12)
    if not pushing:
        a, b = b, a
    low = queue - 2 * STACK
    g.enter(queue, *a)
    paused = g.registers()
    for cut in range(401):
        saved = g.read(low, 2 * STACK + MEM.size)
        state = MEM.unpack(saved[2 * STACK:])
        g.enter(queue - STACK, *b)
        inner = g.returned(g.resume(), queue - STACK)
        # Restore only the registers. A must see all of B's writes.
        g.restore(paused)
        finished = paused[g.pc] == g.layout.stop
        outer = g.returned(paused if finished else g.resume(), queue)
        results = (outer, inner) if pushing else (inner, outer)
        final = MEM.unpack(g.read(queue, MEM.size))
        yield cut, paused[g.pc], state[4], state[0], (*results, *final)
        if finished:
            return
        # Backtrack to the prefix and advance exactly one instruction.
        g.write(low, saved)
        g.restore(paused)
        paused = g.resume(step=True)
    raise Error("QEMU did not return within the proved bound")


def serial(tail, size, slots, push_first):
    head = (tail + size) % 4
    pushed = size < 3 or not push_first
    popped = size > 0 or push_first
    cells = list(slots)
    if pushed:
        cells[head] = 12
    return (int(pushed), int(popped), *cells, (head + pushed) % 4,
            (tail + popped) % 4, cells[tail] if popped else 99)


def check(debugger, qemu, elf, layout, trace, early):
    """Replay both directions and every cursor pair with concrete bytes."""
    scheduled = stale = 0
    with debugger(qemu, elf, layout) as g:
        g.packet("?")
        g.put(f"Z0,{layout.stop:x},{g.width}")
        for tail in range(4):
            for size in range(4):
                demo = tail == size == 0
                slots = (0xa5,) * 4 if demo else (0xa5, 0, 255, 0x42)
                initial = MEM.pack(*slots, (tail + size) % 4, tail, 99)
                pc = serial(tail, size, slots, True)
                cp = serial(tail, size, slots, False)
                for pushing in (True, False):
                    if demo:
                        warm(g, initial)
                    else:
                        g.write(layout.queue - 2 * STACK, bytes(2 * STACK) + initial)
                    rows = []
                    for cut, addr, head, slot, final in interrupt(g, pushing):
                        scheduled += 1
                        if early and pushing and size == 0 and layout.first_bad <= cut < layout.first_bad + 65:
                            stale += 1
                            valid = final == (*pc[:-1], slots[tail])
                        else:
                            valid = final in (pc, cp)
                        if not valid:
                            raise Error(f"QEMU mismatch: tail={tail} size={size} "
                                        f"pushing={pushing} cut={cut} result={final}")
                        if demo and pushing:
                            p, c, a, _, _, _, h, t, out = final
                            rows.append((addr, head, slot, p, c, h, t, a, out))
                    if demo and pushing and rows != trace:
                        raise Error("QEMU differs from the AnTT trace")
    if scheduled != layout.total or stale != (260 if early else 0):
        raise Error(f"unexpected QEMU totals: {stale}/{scheduled}")
    return f"QEMU single-step: {stale:,}/{scheduled:,} stale reads; {len(trace)} trace rows matched"
