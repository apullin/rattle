"""Propose Thumb instruction sites and counts for AnTT's checked paths."""
from embedded.symbolic import Unsupported, Walk


def displacement(first, second):
    """Decode BL's signed offset in halfwords (the PC base is two ahead)."""
    sign = first >> 10 & 1
    i1 = 1 ^ (second >> 13 & 1) ^ sign
    i2 = 1 ^ (second >> 11 & 1) ^ sign
    return ((i1 << 22) | (i2 << 21) | ((first & 1023) << 11) | (second & 2047)) - (sign << 23)


class Thumb(Walk):
    # The divider in Scalar.antt uses five setup instructions, 32 balanced
    # rounds and three exit instructions. Long.antt proves the same cost.
    DIV_HALFWORDS = 22
    DIV_STEPS = 5 + 32 * 13 + 3
    CMP_HALFWORDS = 6
    CMP_STEPS = 4

    # r4,r5 arithmetic, plus MULS r5,r4 and ADDS r6,r6,r5 in an array lookup.
    ALU = {0x1964, 0x1b64, 0x4365, 0x1976} | {0x402c + (op << 6) for op in (0, 1, 2, 3, 12, 13)}

    def follow(self):
        pc = used = branch = 0
        saved = []
        lr = None
        image = self.words
        while pc != 7:  # Four instructions for the mailbox, LDR and a two-halfword BL.
            if not 0 <= pc < len(image) or self.count >= 100_000:
                raise Unsupported("word path does not reach the board exit")
            word = image[pc]
            advance = cost = 1
            if word == 0x2d00:  # CMP r5,#0 at the head of long division.
                yield self.count, pc
                advance, cost = self.DIV_HALFWORDS, self.DIV_STEPS
            elif word in self.ALU:
                yield self.count, pc
            elif word == 0x42ac and image[pc + 2:pc + 3] == [0x2400]:
                # CMP and the conditional materialization of a boolean.
                yield self.count, pc
                advance, cost = self.CMP_HALFWORDS, self.CMP_STEPS
            elif word == 0x4674:  # MOV r4,lr before saving it on the stack.
                saved.append(lr)
            elif word == 0x4720 and saved:  # BX r4 restores the saved return PC.
                advance = saved.pop() - pc
            elif word >> 11 == 30 and pc + 1 < len(image):
                lr = pc + 2
                advance = 2 + displacement(word, image[pc + 1])
            elif word >> 11 == 28:  # B <label>
                advance = 2 + (word & 1023) - (word & 1024)
            elif word == 0xde00:
                raise Unsupported("word path reaches a trap")
            elif word >> 12 == 13:
                if image[pc + 1:pc + 2] == [0xde00]:  # stack and array checks
                    advance = 2
                elif word >> 8 == 0xd1 and branch < len(self.decisions):
                    if self.decisions[branch]:
                        advance = 2 + (word & 255)
                    branch += 1
                else:
                    raise Unsupported("unexpected branch on word path")
            elif word >> 8 == 0xb0:  # SUB/ADD sp,#imm
                used += (word & 127) * (4 if word & 128 else -4)
                self.peak = max(self.peak, used)
            pc += advance
            self.count += cost
        if used or saved or branch != len(self.decisions):
            raise Unsupported("incomplete word path")

    def index_load(self, count, pc):
        # Find the index load from a near slot or an address in r7.
        for at in range(pc - 1, -1, -1):
            if self.words[at] >> 8 == 0x9d or self.words[at] == 0x683d:
                return count - (pc - at - 2), 5  # skip the UDF
        raise Unsupported("cannot locate the array index load")

    def binary(self, op, count, pc):
        if op in {"divide", "remainder"}:
            rem = "true" if op == "remainder" else "false"
            return f"(R.division {rem})", "(refl, omega, refl, refl)", self.DIV_STEPS
        return f"(R.single {self.words[pc]})", "refl", 1

    def comparison(self, op, test, count, pc):
        return str(self.words[pc + 1] >> 8 & 15), "(refl, refl, refl)", self.CMP_STEPS

    @staticmethod
    def budget(count, peak, zero, answer):
        return count + 13, "(omega, omega)"
