"""RV32-specific hints for shared word certificate generation."""
from embedded.symbolic import Unsupported, Walk


class RV32(Walk):
    """Follow the backend's branch-over-JAL convention."""

    def follow(self):
        pc = used = branch = 0
        stack = []
        while pc != 4:  # Back at the boot stub after main's return.
            if not 0 <= pc < len(self.words) or self.count >= 100_000:
                raise Unsupported("word path does not reach the board exit")
            word = self.words[pc]
            code = word & 127
            advance = 1
            if code == 0x33:
                yield self.count, pc
            elif code == 0x6f:  # JAL: J-immediate is a signed byte offset.
                offset = ((word >> 21 & 1023) << 1 | (word >> 20 & 1) << 11 |
                          (word >> 12 & 255) << 12) - ((word >> 31) << 20)
                if word >> 7 & 31 == 1:
                    stack.append(pc + 1)
                advance = offset // 4
            elif word == 0x8067 and stack:
                advance = stack.pop() - pc
            elif code == 0x63:
                kind = word >> 12 & 7
                if kind == 7:  # BGEU sp,t0 in the prologue.
                    advance = 2
                elif kind == 6:  # BLTU index,bound around the array trap.
                    advance = 2
                elif kind == 1 and branch < len(self.decisions):
                    advance = 2 if self.decisions[branch] else 1
                    branch += 1
                else:
                    raise Unsupported("unexpected branch on word path")
            elif word & 0xfffff == 0x10113:  # ADDI sp,sp,imm
                used -= (word >> 20 & 2047) - ((word >> 31) << 11)
                self.peak = max(self.peak, used)
            elif word == 0:
                raise Unsupported("word path reaches a trap")
            pc += advance
            self.count += 1
        if used or stack or branch != len(self.decisions):
            raise Unsupported("incomplete word path")

    def index_load(self, count, pc):
        # Stop just after the actual LW into t1, before the bounds branch.
        # Installing the proved value changes only that written register.
        for at in range(pc - 1, -1, -1):
            inst = self.words[at]
            if inst & 127 == 0x03 and inst >> 7 & 31 == 6:
                break
        else:
            raise Unsupported("cannot locate the array index load")
        arrived = count - (pc - at - 2)  # The intervening trap JAL is skipped.
        return arrived, 6

    def binary(self, op, count, pc):
        return str(self.words[pc]), "refl", 1

    def comparison(self, op, test, count, pc):
        length = 1 if op in {"lt", "gt"} else 2
        instructions = "[ " + ", ".join(map(str, self.words[pc:pc + length])) + " ]"
        if op == "ne":  # XOR and SLTU are both OP instructions.
            next(self.instructions)
        loaded = "(refl, tt)" if length == 1 else "(refl, (refl, tt))"
        return instructions, loaded, length

    @staticmethod
    def budget(count, peak, zero, answer):
        if zero:
            return count + 6, "(omega, omega)"
        return count + 8, f"(B.path instructions stack {count} {peak} ({answer} x) omega omega)"
