# Freestanding Rattle on RV32IM

This experimental path compiles a single Rattle file to a little-endian
RV32IM image for one hart on QEMU's `virt` board. It uses the
[reference front end](../reference/README.md), Rattle's MIR semantics and
AnTT. The self-hosted `rattle` compiler still targets x86-64 Linux.
The [parity status](PARITY.md) records the remaining language, proof and
runtime gaps.

For a complete application, try the [circular buffer](../embedded/cbuf/README.md).
Two builds differ only in the order of two stores. Both satisfy the same
sequential FIFO proof; only one passes the instruction interleaving check.
Run `python3 -B cbuf/demo.py --no-cache` from this directory to build both
images, check the proofs and generate an offline replay.

## Build and run

Use Python 3.10 or newer, the repository's AnTT, GNU RISC-V bare-metal binutils
(`riscv64-unknown-elf-objcopy`), and QEMU with `qemu-system-riscv32`.
On Debian/Ubuntu the latter two packages are `binutils-riscv64-unknown-elf`
and `qemu-system-misc`. The examples and single-step tests were exercised on
QEMU 8.2.2. From the repository root:

```sh
(cd antt && cargo build --release --locked -p antt)
cd rattle/rv32im
python3 rv32.py examples/gcd.rt -o ../build/rv32im/gcd --expect 21 --run
python3 rv32.py examples/crc8.rt -o ../build/rv32im/crc8 --expect 0xf4 --run
python3 rv32.py examples/gray.rt -o ../build/rv32im/gray --input 0x80 --expect 0xc0 --run
python3 rv32.py examples/high_byte.rt -o ../build/rv32im/high_byte --input32 0x89abcdef --expect 0x89 --run
python3 rv32.py examples/rgb332.rt -o ../build/rv32im/rgb332 --input32 0x00ffaa7f --expect 0xf5 --run
python3 rv32.py examples/clamp.rt -o ../build/rv32im/clamp --input32 0x100 --expect 255 --run
python3 rv32.py examples/byte_length.rt -o ../build/rv32im/byte_length --input32 0x10000 --expect 3 --run
python3 rv32.py examples/recursive_length.rt -o ../build/rv32im/recursive_length --input32 0xffffffff --expect 4 --run
python3 rv32.py examples/contrast.rt -o ../build/rv32im/contrast --input32 0x80000000 --expect 130 --run
python3 rv32.py examples/crc8_step.rt -o ../build/rv32im/crc8_step --input32 0x0031 --expect 0x97 --run
python3 rv32.py examples/array_sum.rt -o ../build/rv32im/array_sum --expect 16 --run
python3 rv32.py examples/borrowed_byte.rt -o ../build/rv32im/borrowed_byte --input32 0x89abcdef --expect 0xd3 --run
python3 rv32.py examples/word_array_sum.rt -o ../build/rv32im/word_array_sum --input32 0x89abcdef --expect 0x89 --run
python3 rv32.py examples/packet_bytes.rt -o ../build/rv32im/packet_bytes --input32 0x89abcdef --expect 0xd3 --run
python3 rv32.py examples/tagged_byte.rt -o ../build/rv32im/tagged_byte --input32 0x89abcdef --expect 0x89 --run
python3 rv32.py examples/halfword_packet.rt -o ../build/rv32im/halfword_packet --input32 0x89abcdef --expect 187 --run
python3 rv32.py examples/indexed_bytes.rt -o ../build/rv32im/indexed_bytes --input32 0x89abcdef --expect 137 --run
```

The driver finds `antt/target/release/antt` or `antt` on PATH. Set `ANTT`
to override it. Building the self-hosted compiler is unnecessary.

| Example | Result | Image | Peak stack | RV32 instructions |
| --- | ---: | ---: | ---: | ---: |
| [Euclid: gcd(1071, 462)](examples/gcd.rt) | 21 | 572 B | 272 B | 281 |
| [CRC-8/SMBUS of `123456789`](examples/crc8.rt) | 244 (0xf4) | 1,360 B | 528 B | 2,520 |
| [Gray code, byte input](examples/gray.rt) | `x ^ (x >> 1)` | 228 B | 96 B | 48 or 50 |
| [High byte of a word](examples/high_byte.rt) | `x >> 24` | 192 B | 80 B | 39 or 41 |
| [RGB888 to RGB332](examples/rgb332.rt) | `0xXXRRGGBB` → `RRRGGGBB` | 592 B | 240 B | 136 or 138 |
| [Saturating cast](examples/clamp.rt) | `min(x, 255)` | 268 B | 96 B | 49, 50 or 51 |
| [Significant bytes](examples/byte_length.rt) | 0 to 4 | 496 B | 192 B | 63, 132, 199, 266 or 333 |
| [Same count, recursive](examples/recursive_length.rt) | 0 to 4 | 460 B | 208–720 B | 71, 135, 197, 259 or 321 |
| [Contrast stretch](examples/contrast.rt) | 0 to 255 | 864 B | 384 B | 113, 139 or 186 |
| [CRC-8/SMBUS update](examples/crc8_step.rt) | next CRC byte | 796 B | 304 B | 917 or 919 |
| [Array mutation and sum](examples/array_sum.rt) | 16 | 2,036 B | 480 B | 873 |
| [Borrowed word update](examples/borrowed_byte.rt) | `(x >> 24) ^ 90` | 844 B | 240 B | at most 201 |
| [Word array sum](examples/word_array_sum.rt) | high byte, 137 at `0x89abcdef` | 1,492 B | 352 B | at most 609 |
| [Packet copy and borrowed field](examples/packet_bytes.rt) | high byte XOR 90, 211 at `0x89abcdef` | 2,448 B | 448 B | at most 595 |
| [Tagged byte](examples/tagged_byte.rt) | high byte, 137 at `0x89abcdef` | 1,580 B | 256 B | at most 333 |
| [Halfword packet](examples/halfword_packet.rt) | inverted high byte XOR second byte, 187 at `0x89abcdef` | 2,140 B | 464 B | at most 517 |
| [Input-selected byte](examples/indexed_bytes.rt) | one of the input's four bytes, 137 at `0x89abcdef` | 1,804 B | 448 B | at most 439 |

Counts start at the image's first instruction and include the exit store.
They exclude the reset ROM and the parking loop. These are instruction
counts for these exact programs, not cycle counts.

Each output directory has `firmware.bin`, a flat image; `firmware.elf`,
an ELF32 executable with one RX segment; and `proof/`, an AnTT project
with the original source bytes, words, raw bytes, ELF file bytes and checked claims.
`--expect` requires a particular return value. `--run` also boots the ELF in
QEMU and compares its exit status before writing the files. The driver
returns zero on agreement, even for a nonzero guest result.

## Constraining stack use and execution time

`--max-stack` (bytes) and `--max-instructions` (retired instructions through
the exit store) apply to **every input**, including when using `--verify`.
For example:

```sh
python3 rv32.py examples/recursive_length.rt -o ../build/rv32im/recursive_length --input32 0 --max-stack 720 --max-instructions 321 --run
```

Zero uses only 208 bytes and 71 instructions. A limit of 719 bytes would
still reject the build, because a four-byte input needs 720. The generated
`resources` theorem pairs the actual run with [both bounds](src/Budget.antt).
For symbolic inputs the bounds can be conservative: the checker considers
all proved paths and budgets up to eight exit instructions for an unknown
byte. They are upper bounds, not a promise that some input attains them.
No output is published on a budget failure.

## Addressable values

The [addressed backend](../embedded/src/Addressed.antt) handles fixed-size arrays,
tuples, ordinary structs and enums using MIR's RV32 layouts. Aggregate
arguments are copied by value; an aggregate return writes into a hidden,
caller-owned result buffer. Shared and mutable references have real stack
addresses. Array accesses check their bounds before computing an address.
The array-sum example modifies a byte array and passes a shared reference
to a loop-based helper.

Byte and halfword stores preserve neighbouring bytes. The
[decoder](src/Machine.antt) rejects uninitialized and misaligned reads.
Frames are explicitly initialized, including padding, so no certificate
assumes that RAM started at zero. This does not initialize source values:
the MIR witness still rejects reads of uninitialized or expired storage.
Each frame is aligned to 16 bytes, smaller than 2,048 bytes, and checked
against the stack's lower bound before its first store.

Closed, byte-input and word-input programs can use aggregates. The
universal word proof handles nested arrays, tuples, structs and enums
with `u8`, `u16`, `u32`, `bool`, unit and reference fields, including aggregate
arguments and returns. Shared and mutable references retain the caller's
memory across calls, including borrowed fields and array elements.
[Aggregate certificates](../embedded/src/Aggregates.antt) check each field's actual
type, layout, offset and bytes against MIR, and use the language's layout
soundness theorem to justify decoding.

[Unsigned halfwords](../embedded/src/Half.antt) have checked arithmetic, bit operations,
comparisons, shifts and exact casts. The proof follows the target's
two-instruction normalization and retains both stored byte expressions
through aggregate copies and returns. The [halfword packet](examples/halfword_packet.rt)
mutates one halfword through a borrowed array while preserving its neighbour,
then proves its source postcondition for every input word.

An array index can depend on the input when its bounds can be proved,
for example `bytes[(input & 3) as usize]` on a four-element array.
The proof partitions the possible indices and checks every selected
element; the firmware keeps its ordinary indexing code. Indices participate
in the same 32-path limit as branches. Unknown bounds or too many paths
reject the build. Constant loop counters also work.
The [word array sum](examples/word_array_sum.rt) demonstrates an indexed
loop. The [packet example](examples/packet_bytes.rt) returns a struct
containing an array and mutates it through a borrowed field.
[Tagged bytes](examples/tagged_byte.rt) checks both an empty variant and
a variant carrying a byte for every word input.
The [indexed byte example](examples/indexed_bytes.rt) passes an input-derived
index and a borrowed array to a helper, with a source postcondition for all
four choices. The [index lemmas](../embedded/src/Index.antt) justify both MIR's selected
field and the target register used for its bounds check and address calculation.
Use a borrowed match (`match &items[index]`) for indexed enum elements,
and dereference their borrowed fields in the selected arm.

## Source contracts

The [contract interpreter](../embedded/src/Contracts.antt) extracts main's clauses
from the recorded source through Rattle's grammar. For example:

```rattle
#[total]
fn main(x: u32) -> u8
    ensures { result ≡ min x 255 }
{
    if x < 256 { x as u8 } else { 255 }
}
```

Supported terms are natural-number literals, the entry parameter,
`result`, `+`, `-`, `*`, `/`, `%`, `^`, `bit_and`, `bit_or`, `bit_xor`,
`min` and `max`. Supported propositions use `≡`, `≢`, `<`, `≤`, `>`,
`≥`, `×`, `⊎`, `→`, `⊤` and `⊥`, with parentheses and AnTT's spacing.
Numerals can be decimal, hexadecimal, octal or binary, with underscores
between digits. Subtraction is natural subtraction. `result` is available
only in postconditions.

The generated `contract` and `satisfies` theorems retain the original
preconditions. Closed programs check their result, byte programs check
every row, and word programs prove the postcondition on every symbolic
path. A false postcondition rejects the build, even when it holds for the
selected sample. Firmware safety and resource admission still cover every
input, including inputs outside a narrower `requires`.

Main can use `#[total]`, `#[never_panics]` and `#[partial]`; the admitted
firmware always has a finite, non-faulting execution in the board model.
Helper contracts and attributes, external specification/proof modules,
quantifiers, signed specifications and contracts about reference state
are unsupported. Unsupported clauses are rejected, rather than erased.
This restricted interpreter is part of the trusted front end; it is not
the native compiler's full AnTT contract elaborator.

## Supplying a byte at boot

With `--input`, the entry point is `fn main(input: u8) -> u8`. The boot
loader places a byte at `0x80020000`, just above the stack. The stub reads
it with `lbu` into a0. The image and its proof are identical for every
choice of input. Try a different value on the existing image:

```sh
python3 rv32.py examples/gray.rt -o ../build/rv32im/gray --verify --input 0xff --expect 0x80 --run
```

The selected input affects only the displayed report, `--expect` and the
QEMU run. A fault or a timeout for **any** of the 256 inputs rejects the
build. The [input proof](../embedded/src/Inputs.antt) checks all 256 reports in AnTT,
then uses `of_all_below` to prove the claim for an arbitrary byte. The proof
contains the table of results; the firmware computes its answer directly.

## Supplying a word at boot

With `--input32` the entry point is `fn main(input: u32) -> u8`. The stub
uses `lw` at the same address, reading a little-endian word. For example,
this runs the same high-byte image with a different input:

```sh
python3 rv32.py examples/high_byte.rt -o ../build/rv32im/high_byte --verify --input32 0x00ffffff --expect 0 --run
```

The selected word supplies a sample run. AnTT
then checks the generated [word theorem](../embedded/src/Words.antt) with a symbolic
variable `x < 4294967296`. The proof and image are independent of the sample.
For the high-byte example the certificate's `answer x` is `x / 2^24`.
The `correct_answer` theorem connects the public `answer x` to both the
linked MIR and the booted ELF. The certificate's `profile x` gives the result, instruction count and
peak stack for that word. Only the exit stub needs a case check over its
256 possible **outputs**.

For example, the clamp has two MIR paths. Under `x < 256` the exact cast
to `u8` is safe. The other path returns 255. Both proofs check the linked
function, including the code skipped by each jump, and follow the actual
branch instructions from reset through return. Input 255 takes 51
instructions; 256 takes 50. Try them with the same proof:

```sh
python3 rv32.py examples/clamp.rt -o ../build/rv32im/clamp --verify --input32 255 --expect 255 --run
```

The automatic proof covers a smaller fragment than byte input:

- `u32`, `u16`, `u8` and 32-bit `usize` expressions with named locals and reassignment,
  returning a byte. Casts to smaller types must be exact.
  [Byte](../embedded/src/Byte.antt) and [halfword](../embedded/src/Half.antt) operations have their
  own overflow checks; a left shift discards high bits.
- `&`, `|`, `^`, [`!`](../embedded/src/Invert.antt), shifts by counts below the operand
  width, division and remainder by positive values, and addition, subtraction and
  multiplication when the bounds suffice. The [range rules](../embedded/src/Calc.antt)
  are conservative. For example, `(x >> 23) as u8` fails even at sample
  zero, whereas `((x >> 23) & 255) as u8` works.
- Unsigned comparisons `==`, `!=`, `<`, `<=`, `>`, `>=` in nested `if`/`else`
  expressions or followed by a cast to `u8`. For example, `(x >= 0x80000000) as u8` returns 1 for the upper
  half of the word range and 0 otherwise. Integer `match` patterns lowered
  to these comparisons work too, including alternatives and wildcards.
  Boolean results can also be cast to `u16`, `u32` and `usize`.
  Guards can use short-circuit `&&`, `||` and boolean `!`.
- A branch can establish a lower or upper bound for later uses, e.g.
  `if x == 0 { 0 } else { (255u32 / x) as u8 }`. Proof size grows with
  the number of paths. The generator allows at most 32 symbolic paths and
  2,048 executed MIR statements per path. Exceeding a limit or encountering
  an unsupported operation on a required path rejects the build. There is
  no fallback to certifying only the sample.
- Bounded `while` and `loop`, including `break` and early return. Each
  [iteration](../embedded/src/Loop.antt) must check against the same body, starting
  with the previous iteration's locals and memory. The driver expands
  at most 100 iterations including the final guard. For `byte_length`,
  each shift reduces the upper bound by a factor of 256. After four
  shifts only zero is possible, so there are five paths to check. The
  firmware itself still contains the loop.
- Direct [calls](../embedded/src/AggregateCalls.antt), including bounded recursion and up to
  eight arguments. The generator follows at most 32 nested calls.
  Helpers can take and return `u32`, `u16`, `u8`, `usize`, `bool` and `()`. Named bytes
  and halfwords can be widened for arithmetic. A condition returned by a
  helper can justify the caller's cast. For example, `if fits(x)` can
  refine `x` when `fits` tests `x <= 255`.
- Shared and mutable references to scalars, including byte stores, calls
  and returned references. Callees use the caller's actual MIR memory, and
  a mutation remains visible after return. The pointer certificates keep
  MIR provenance; expired storage cannot satisfy a load's proof obligation.
- Fixed-size nested aggregates with the same scalar/reference leaves,
  aggregate calls and returns, enum tag checks and matches. Input-derived
  array indices need proved bounds and fit the path limit. Full-word aggregate
  copies retain their exact per-byte expressions, including across calls.

Compare the [loop](examples/byte_length.rt) and
[recursive](examples/recursive_length.rt) byte counters to see why the stack bound matters. The recursive image saves 36 bytes of
code, but uses an additional 128 bytes of stack per significant byte.
For `0xffffffff` it needs 720 bytes, versus 192 for the loop.

The CRC update takes a prior CRC in bits 8–15 and a data byte in bits 0–7.
The integration test feeds the same ELF all nine bytes of `123456789`,
checking each update against an independent implementation. It reaches
`0xf4`. This is a test of the algorithm; the theorem connects the MIR to
the image for every input word.

## Check an existing image

From this directory:

```sh
python3 rv32.py examples/gcd.rt -o ../build/rv32im/gcd --verify --no-cache --expect 21 --run
../../antt/target/release/antt check --no-cache --step-limit 10000000000 ../build/rv32im/gcd/proof/src/Lib.antt
python3 -B -m unittest -v test_rv32
```

`--verify` reconstructs the artifacts, checks the certificate and compares
all four files without overwriting them. `--no-cache` checks the proof and
its imports from source. The direct AnTT command checks the embedded data
alone; use `--verify` to bind that data to files on disk. Project paths
are relative to the output directory. Regenerate after moving it.

The tests compare boundary encodings with GNU `as` and `ld`, boot the flat
binaries directly and compare stack and instruction counts against QEMU
traces. They cover signed and unsigned arithmetic, recursion, pattern matching,
calls, invalid or altered builds, and [bad reset code](src/Tests.antt).
They run the same Gray-code ELF in QEMU for all 256 bytes.

The [RV32IM workflow](../../.github/workflows/rv32im.yml) builds AnTT,
checks the proof libraries without the cache, runs the integration suite,
and boots the aggregate and halfword examples in QEMU. It uploads their
checked firmware and certificates. Local checks and a GitHub workflow run
are separate results; the workflow needs to run on the pushed branch.

## What is proved

[Verify.antt](../embedded/src/Verify.antt), [Inputs.antt](../embedded/src/Inputs.antt) and
[Words.antt](../embedded/src/Words.antt) define the closed, byte and word claims.
The initial `antt nf`
evaluation proposes a result and image. A separate `antt check` checks
the generated theorem `valid`:

1. Running the reference front end and [code generator](../embedded/src/Codegen.antt)
   on the recorded source produces exactly these words, including unreachable
   instructions. The [loader model](src/Firmware.antt) checks the ELF32 entry
   point and load segment, extracts exactly the recorded binary and decodes
   its little-endian bytes to exactly those words.
2. For closed and byte programs the [source witness](../embedded/src/Source.antt) uses Rattle's
   [proof-producing runner](../logic/semantics/machine/tests/src/Run.antt)
   and its `by_running` theorem. The linked MIR program
   [may return](../logic/semantics/machine/src/Machine.antt) that `u8`
   with an empty external event trace. For word input a [symbolic
   trace](../embedded/src/Trace.antt) reconstructs the linked function's exact body.
   [Effects.antt](../embedded/src/Effects.antt) derives the same machine-level claim
   by composing frame reservations, loop steps, calls, returns and memory
   requests. A call must enter the linked function and restore its caller's
   continuation. MIR loads must decode the actual bytes stored, including
   one-byte booleans and `u8`s even though target slots are four bytes.
3. An [independent instruction decoder](src/Machine.antt) executes those
   words from the entry PC. Only x0 is fixed to zero. For **every initial
   value of the other registers and stack words**, including unspecified
   contents, the program reaches the finisher with the same result,
   instruction count and peak stack use.
   An invalid instruction, undefined read, out-of-bounds access, misaligned
   stack, failed restoration of sp or exhausted budget cannot count as success.

The [instruction selection theorem](src/Word.antt) holds for arbitrary
`u32` operands in t0/t1 whenever the corresponding MIR operation is defined.
It covers the ten arithmetic and bitwise operators above and all six
comparisons. It proves the result bits, PC advance and preservation of the
rest of the state using the real assembler and decoder. [Block.antt](src/Block.antt)
lifts those steps to an image at any valid PC. The word certificates use
this theorem for arithmetic and comparisons and [check the intervening
instructions](src/Route.antt) from reset through the return to the [finisher](src/Exit.antt).
The [shared generator](../embedded/symbolic.py) proposes MIR witnesses and the
[RV32 walker](symbolic.py) identifies instruction blocks. An incorrect
source trace, operand, bound, instruction address or result invalidates
the proof.

[Execution.antt](../embedded/src/Execution.antt) proves that success yields a finite
sequence of architectural steps and that its result is unique. The generated
`refinement` theorem therefore quantifies over **every terminating execution
of this ELF in that model**, without a fuel bound in its premise.

[Refinement.antt](../embedded/src/Refinement.antt) additionally proves that every
competing execution prefix has a halting suffix and cannot fault, and that
no infinite sequence of architectural steps exists. The generated
`execution`, `safety`, `termination`, `prefix_budget` and `stack_safe`
theorems expose this evidence for every input and initial state. Every
successor keeps sp aligned and in the stack region, and termination
requires restoration of sp.

This validates each image for its entire input domain and establishes its
supported main postconditions. Its MIR connection establishes a permitted
execution; it does not establish freedom from faults on every MIR execution
or a general compiler theorem. The statement
relies on the reference lowering, Rattle's semantics, AnTT (including its
native extensions and any enabled cache), and the accuracy of this RV32
subset and board model. The driver checks the ELF payload with GNU objcopy;
the actual QEMU loader, emulator and physical hardware are outside the proof.

## Target and limits

- One file of functions and ordinary struct/enum declarations with a zero-argument, byte-input or word-input entry
  point returning `u8`, direct calls with up
  to eight arguments, recursion, conditionals, loops and integer matches.
  Values are `()`, `bool`, 8/16/32-bit signed or unsigned integers,
  and 32-bit `isize`/`usize`, fixed arrays, tuples, structs, enums and
  references. Strict overflow, invalid shifts, division
  by zero and out-of-range casts fault if executed.
- No streaming I/O, standard library, allocator, raw user pointers,
  statics, generics, floating point, atomics, threads,
  interrupts or peripheral APIs. The reference does not check borrowing,
  moves or mutability. The driver rejects unsupported contracts, attributes and unsafe
  blocks; see [the reference's limitations](../reference/README.md#what-it-doesnt-check).
- The upstream witness (also used for the selected word sample) searches up to 100 iterations per loop and 2,000
  MIR machine steps. The RV32 checker allows 100,000 instructions. AnTT
  can also reach resource limits before these bounds.
- The [boot stub](src/Codegen.antt) enters at `0x80000000`. Code occupies
  at most 64 KiB. The downward-growing stack occupies
  `[0x80010000, 0x80020000)`. Frames are 16-byte aligned and smaller
  than 2,048 bytes; the prologue checks the lower bound before any store.
  Arguments use a0–a7 and scalar results a0. An aggregate result consumes
  a0 for its hidden buffer pointer. This is an internal calling
  convention, with no external linker or OS.
- The stub writes `0x5555` for success, or `(status << 16) | 0x3333`
  for a nonzero result, to the QEMU virt test finisher at `0x100000`.
  It then parks. A physical board would need its own memory map, reset
  path, output mechanism and corresponding model. The separate
  [Cortex-M0 backend](../cortexm0/README.md) targets QEMU's micro:bit v1.
