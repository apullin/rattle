"""Replay the AnTT experiment with the GDB stub of a local RV32 QEMU child."""

import select
import struct
import subprocess

from rv32 import Error, QEMU

QUEUE = 0x8001fff0
RETURN = 0x80000008
STACK = 512
REGS = struct.Struct("<33I")  # x0..x31, pc
MEM = struct.Struct("<4BIIB")  # slots, head, tail, out


class Debugger:
    """The small subset of GDB remote packets used in this experiment."""

    def __init__(self, elf):
        self.proc = subprocess.Popen(
            [*QEMU, "-kernel", elf, "-S", "-gdb", "stdio"],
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
        return REGS.unpack(bytes.fromhex(self.packet("g")))

    def restore(self, registers):
        self.put("G" + REGS.pack(*registers).hex())

    def enter(self, top, pc, arg):
        regs = [0] * 33
        regs[1], regs[2], regs[10], regs[11], regs[32] = RETURN, top, QUEUE, arg, pc
        self.restore(regs)

    def read(self, address, size):
        return bytes.fromhex(self.packet(f"m{address:x},{size:x}"))

    def write(self, address, data):
        self.put(f"M{address:x},{len(data):x}:" + data.hex())

    def resume(self, step=False):
        response = self.packet("s" if step else "c")
        if not response.startswith(("T05", "S05")):
            raise Error(f"unexpected QEMU stop: {response}")
        return self.registers()


def returned(regs, top):
    if (regs[32], regs[2]) != (RETURN, top):
        raise Error(f"wrong return PC or stack: {regs[32]:#x}, {regs[2]:#x}")
    return regs[10]


def interrupt(g, push, pop, pushing, initial):
    """Use single steps for A's prefixes; stop B and A's suffix on return."""
    a, b = (push, 12), (pop, QUEUE + 12)
    if not pushing:
        a, b = b, a
    low = QUEUE - 2 * STACK
    g.write(low, bytes(2 * STACK) + initial)
    g.enter(QUEUE, *a)
    paused = g.registers()
    for cut in range(401):
        saved = g.read(low, 2 * STACK + MEM.size)
        state = MEM.unpack(saved[2 * STACK:])
        g.enter(QUEUE - STACK, *b)
        inner = returned(g.resume(), QUEUE - STACK)
        # Restore only the registers. A must see all of B's writes.
        g.restore(paused)
        finished = paused[32] == RETURN
        outer = returned(paused if finished else g.resume(), QUEUE)
        results = (outer, inner) if pushing else (inner, outer)
        final = MEM.unpack(g.read(QUEUE, MEM.size))
        yield cut, paused[32], state[4], state[0], (*results, *final)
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


def check(elf, push, pop, trace, early):
    """Replay both directions and every cursor pair with concrete bytes."""
    scheduled = stale = 0
    with Debugger(elf) as g:
        g.packet("?")
        g.put(f"Z0,{RETURN:x},4")
        for tail in range(4):
            for size in range(4):
                demo = tail == size == 0
                slots = (0xa5,) * 4 if demo else (0xa5, 0, 255, 0x42)
                initial = MEM.pack(*slots, (tail + size) % 4, tail, 99)
                pc = serial(tail, size, slots, True)
                cp = serial(tail, size, slots, False)
                for pushing in (True, False):
                    rows = []
                    for cut, addr, head, slot, final in interrupt(g, push, pop, pushing, initial):
                        scheduled += 1
                        if early and pushing and size == 0 and 249 <= cut < 314:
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
    if scheduled != 9796 or stale != (260 if early else 0):
        raise Error(f"unexpected QEMU totals: {stale}/{scheduled}")
    return f"QEMU single-step: {stale:,}/{scheduled:,} stale reads; {len(trace)} trace rows matched"
