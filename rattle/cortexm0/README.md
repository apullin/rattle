# Checked Rattle firmware for Cortex-M0

This experimental backend takes one Rattle file to ARMv6-M Thumb instructions
for QEMU's **micro:bit v1** (nRF51). It uses the reference compiler and AnTT,
not the self-hosted x86-64 compiler. It needs no C library, cross linker,
board SDK or arithmetic runtime.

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
proofs, resource checking and packaging. Only the target-specific selector,
instruction formats, reset/exit code, loader and machine model change.
The symbolic RV32 word proofs depend on its instructions and have not
been ported. Use `fn main() -> u8` or `fn main(x: u8) -> u8` on M0.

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

Compact instructions save flash once the code outweighs the vector table.
M0 needs extra instructions for some stack addresses, flag-based comparisons
and [software division](src/Scalar.antt). It uses eight-byte stack alignment,
compared with sixteen on RV32. Both targets allocate a word for each
scalar local; neither has a register allocator.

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
breakpoint; the two halfwords of BL count once. This is validation of one
image, not an all-program compiler theorem or a proof of hardware behavior.

- The [internal calling convention](src/Emitter.antt) uses r0–r3 for
  arguments, including any hidden aggregate result pointer, and r0 for
  scalar results. Scratch registers are caller-clobbered. It is not AAPCS.
  Frames are limited to 1008 bytes. If a short branch cannot reach its
  label, the [assembler](src/Assembler.antt) lays out the program again
  using BL for label jumps. BL spans the flash. Its link register is
  scratch after the prologue has saved the caller's return address.
- Supported programs include strict signed/unsigned 8-, 16- and 32-bit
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
uninitialized state and invalid instructions.
