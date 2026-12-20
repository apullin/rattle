# Checked Rattle firmware for Cortex-M0

This experimental backend takes one Rattle file to ARMv6-M Thumb instructions
for QEMU's **micro:bit v1** (nRF51). It uses the reference compiler and AnTT,
not the self-hosted x86-64 compiler. It needs no C library, cross linker,
board SDK or arithmetic runtime.

For the [circular buffer demo](../embedded/cbuf/README.md), run
`python3 -B cbuf/demo.py --no-cache` from this directory. It checks
the compiled FIFO API, proves all 10,548 single-interruption schedules,
and replays a stale read with QEMU's debugger on a second build.

## Build and run

Use Python 3.10+, LLVM (`llvm-objcopy` and, for the tests, `llvm-mc`),
and `qemu-system-arm`. On Ubuntu 24.04 the packages are `llvm` and
`qemu-system-arm`. From the repository root:

```sh
(cd antt && cargo build --release --locked -p antt)
cd rattle/cortexm0
python3 m0.py examples/percent.rt -o ../build/cortexm0/percent --input 192 --expect 75 --run --no-cache
```

[percent.rt](examples/percent.rt) converts a sample from 0–255 to a rounded
percentage. The certificate proves the formula for **every** sample and
bounds the result by 100. `--input` selects a byte for `--expect` and QEMU.
The byte is supplied at boot, not baked into the program. Check the same
files with a different sample and enforce resource limits:

```sh
python3 m0.py examples/percent.rt -o ../build/cortexm0/percent --input 255 --expect 100 --verify --run --max-stack 112 --max-instructions 185
python3 m0.py ../rv32im/examples/gcd.rt -o ../build/cortexm0/gcd --expect 21 --run
```

For a 32-bit input, [sample_mean.rt](examples/sample_mean.rt) packs a count
into the high halfword and a sum into the low halfword. It returns zero
for an empty batch, otherwise the integer mean capped at 255. These commands
build the image for 510 / 4 and recheck the same files with a count of zero:

```sh
python3 m0.py examples/sample_mean.rt -o ../build/cortexm0/sample_mean --input32 0x000401fe --expect 127 --run --no-cache
python3 m0.py examples/sample_mean.rt -o ../build/cortexm0/sample_mean --input32 0x0000ffff --expect 0 --verify --run --max-stack 216 --max-instructions 571
```

`--input32` selects a boot sample for `fn main(batch: u32) -> u8`.
The [certificate](../embedded/src/Words.antt) proves the source postconditions
and resource limits for **all 2³² words**. Even the second command must
allow 571 instructions: its sample skips division, but other inputs need it.
Omit both input flags for a closed `fn main() -> u8`.

The output includes `firmware.bin`, `firmware.elf`, and a `proof/` AnTT
project. `--verify` rebuilds and compares all four files including the
project manifest and certificate. The proof manifest uses relative paths
to this checkout. To check the published certificate directly:

```sh
../../antt/target/release/antt check --no-cache --step-limit 10000000000 ../build/cortexm0/percent/proof/src/Lib.antt
```

## Transfer from RV32IM

The [shared backend](../embedded/README.md) handles reference lowering,
scalar and aggregate MIR traversal, contracts, execution and refinement
proofs, resource checking and packaging. The same [symbolic proof generator](../embedded/symbolic.py)
and [word tests](../embedded/word_cases.py) run on both targets. Each
backend has its own selector, instruction proofs, reset/exit code, loader
and machine model. Both use the reference compiler; see the [comparison
with native x86-64](../rv32im/PARITY.md).

Here are measured results using the same source files. The M0 image sizes
include 192 bytes of vectors. Each pair is **M0 / RV32IM**. Stack and
instruction numbers are certified upper bounds across admitted inputs;
code sizes exclude ELF metadata. Instructions are not cycle times.

| Source | Raw bytes | Peak stack bytes | Instructions |
|---|---:|---:|---:|
| [Gray code](../rv32im/examples/gray.rt) | 328 / 228 | 88 / 96 | 64 / 50 |
| [Percent](examples/percent.rt) | 416 / 360 | 112 / 112 | 185 / 83 |
| [GCD](../rv32im/examples/gcd.rt) | 568 / 572 | 256 / 272 | 415 / 281 |
| [CRC-8](../rv32im/examples/crc8.rt) | 886 / 1360 | 512 / 528 | 2499 / 2520 |
| [Borrowed array](../rv32im/examples/array_sum.rt) | 1314 / 2036 | 464 / 480 | 948 / 873 |
| [High byte](../rv32im/examples/high_byte.rt) | 310 / 192 | 72 / 80 | 55 / 41 |
| [Sample mean](examples/sample_mean.rt) | 588 / 608 | 216 / 224 | 571 / 124 |
| [Contrast stretch](../rv32im/examples/contrast.rt) | 728 / 864 | 376 / 384 | 638 / 186 |
| [Significant bytes, loop](../rv32im/examples/byte_length.rt) | 474 / 496 | 192 / 192 | 367 / 333 |
| [Significant bytes, recursive](../rv32im/examples/recursive_length.rt) | 474 / 460 | 712 / 720 | 390 / 321 |
| [Word array sum](../rv32im/examples/word_array_sum.rt) | 1016 / 1492 | 344 / 352 | 668 / 609 |
| [Halfword packet](../rv32im/examples/halfword_packet.rt) | 1348 / 2140 | 448 / 464 | 562 / 517 |
| [Input-selected byte](../rv32im/examples/indexed_bytes.rt) | 1196 / 1804 | 448 / 448 | 492 / 439 |

Compact instructions save flash once the code outweighs the vector table.
M0 needs extra instructions for some stack addresses, flag-based comparisons
and [software division](src/Scalar.antt). It uses eight-byte stack alignment,
compared with sixteen on RV32. Both targets allocate a word for each
scalar local; neither has a register allocator.

On M0 the loop and recursive byte counters occupy exactly the same flash.
The loop saves **520 bytes of peak stack**. The mean uses 20 fewer bytes
of flash than on RV32IM but the software divider dominates its instruction
count. The bounds include startup and exit on each board.

## How a word proof works

Each symbolic path reconstructs a permitted execution of the linked MIR.
The [Thumb walker](thumb.py) suggests where operations occur in the image.
AnTT checks those positions and the intervening instructions against the
decoder. The proof covers both arms of a guard, including paths that the
chosen boot sample never takes. Only the [exit proof](src/Exit.antt) needs
to consider the 256 possible result bytes.

- [Arithmetic](src/Alu.antt) includes strict unsigned arithmetic, shifts
  and bit operations. Each [comparison](src/Compare.antt) produces a
  boolean in four instructions whichever arm is taken.
- ARMv6-M lacks hardware division. For a nonzero divisor, the word-input
  [divider](src/Scalar.antt) computes quotient and remainder in 32 rounds.
  [Division](src/Division.antt) proves the arithmetic and [Long](src/Long.antt)
  checks the 22 halfwords in the loaded image and all 424 executed instructions.
  Closed and byte-input programs keep their shorter variable-cost routine.
- The [shared word fragment](../rv32im/README.md#supplying-a-word-at-boot)
  covers unsigned bytes, halfwords and words, booleans, exact casts,
  guarded loops, direct calls, recursion, references, arrays, tuples,
  structs and enums. An input-derived array index needs a proved bound.
  Branches and index choices share a 32-path limit. The generator allows
  2,048 MIR statements per path, 100 loop iterations and 32 nested calls.
  Unsupported paths reject the build, even if the sample succeeds.

## What the certificate covers

The [loader](src/Firmware.antt) checks an ELF32 ARM EABI5 executable with
one RX segment at flash address zero and entry 193. A flat image starts
with SP `0x20004000`, reset PC `0x000000c1` (the low bit selects Thumb),
and 184 zero bytes. Code starts at byte 192 of the 256 KiB flash. Of the
16 KiB SRAM, the first 16 bytes hold the input at `0x20000000` and the
exit arguments at `0x20000008`; the stack grows down from the top.

For every admitted input and arbitrary initial register and SRAM contents,
the certificate checks the exact source, generated instructions, both
image formats, a permitted linked MIR result, and a terminating run of
the [independent decoder](src/Machine.antt). It checks the supported
[main contract fragment](../rv32im/README.md#source-contracts), the maximum
stack use and the instruction bound. The count includes the semihosting
breakpoint; the two halfwords of BL count once. The [refinement proof](../embedded/src/Refinement.antt)
rules out faulting prefixes and infinite runs in this model. A `requires`
clause restricts the postcondition; safety and resource bounds still apply
to the entire input domain. This is validation of one image, not an
all-program compiler theorem or a proof of hardware behavior.

- The [internal calling convention](src/Emitter.antt) passes up to eight
  arguments in r0–r3 and r8–r11. A hidden aggregate result pointer consumes
  r0, which also returns scalar results. The caller spills live values before
  calls. This is not AAPCS. Frames are eight-byte aligned and limited to
  2,040 bytes. If a short branch cannot reach its
  label, the [assembler](src/Assembler.antt) lays out the program again
  using BL for label jumps. BL spans the flash. Its link register is
  scratch after the prologue has saved the caller's return address.
- Closed and byte-input programs support strict signed/unsigned 8-, 16- and 32-bit
  arithmetic, booleans, loops, direct calls, bounded recursion, matches,
  stack arrays, tuples, structs, enums and references. Unsupported operations,
  failing runs and exhausted bounds reject the build. The reference witness
  allows 100 iterations per loop and 2,000 MIR steps; target fuel is 100,000.
- Only a modeled subset of Thumb is accepted. Conditional branches require
  a live comparison. Unsupported instructions, unavailable reads and invalid
  stack accesses stop validation. The model excludes interrupts, peripherals,
  faults handled by firmware, concurrency and a runtime allocator.
- The [boot stub](src/Codegen.antt) reports the result using QEMU semihosting
  (`SYS_EXIT_EXTENDED`, `BKPT 0xab`). This is an emulator target. Real hardware
  needs a board-specific exit path and exception handling. M0+ has not been
  tested separately.

## Tests

```sh
../../antt/target/release/antt check --no-cache --step-limit 10000000000 src
python3 -B -m unittest -v test_thumb test_m0
```

The [encoding tests](test_thumb.py) compare against LLVM. The
[integration suite](test_m0.py) runs ELF and flat images, compares PC/SP
traces against QEMU, and checks rejection of altered images, invalid programs
and over-budget builds. The [model checks](src/Tests.antt) also exercise
uninitialized state and invalid instructions. The [Cortex-M0 workflow](../../.github/workflows/cortexm0.yml)
publishes checked firmware and certificates for all three entry modes.
