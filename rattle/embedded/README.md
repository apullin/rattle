# Freestanding reference backends

The [reference front end](../reference/README.md) compiles one Rattle file
against a supplied 32-bit target. The [driver](firmware.py) asks AnTT for
a candidate, packages that candidate as an ELF and a flat image, then asks
the kernel to check a certificate before publishing the files. The Python
driver is not the instruction selector.

- [Frontend](src/Frontend.antt) produces a linked MIR program.
  [Codegen](src/Codegen.antt) and [Addressed](src/Addressed.antt) traverse
  its functions using an architecture's [instruction operations](src/Emitter.antt).
  Both internal ABIs store locals on the stack, pass consecutive arguments
  in registers, and pass a hidden pointer for aggregate results.
- The [board](src/Platform.antt) supplies a reset state, a deterministic
  decoder step and a stack policy. The decoder is separate from the emitter.
  The [runner](src/Runner.antt) checks the stack after each instruction and
  counts the exit instruction. A successful run gives a [finite execution](src/Execution.antt);
  [refinement](src/Refinement.antt) rules out faulting prefixes and infinite
  runs for that image and initial state.
- A [backend](src/Backend.antt) connects this to the target layout,
  code generator and image loader. [Closed](src/Verify.antt) and
  [all-byte](src/Inputs.antt) certificates check each return against a
  [permitted MIR execution](src/Source.antt). The [contract interpreter](src/Contracts.antt)
  handles a natural-number fragment of main's clauses. These are per-image
  checks, not a compiler correctness theorem or the native proof pipeline.

Each target supplies its own startup, encoders, relocations, instruction
selection, independent decoder, RAM model and boot checks. The RV32IM
symbolic word-input proof also depends on RV32-specific instruction blocks.
See [RV32IM](../rv32im/README.md) and [Cortex-M0](../cortexm0/README.md)
for build instructions, proof limits and a comparison on the same programs.
