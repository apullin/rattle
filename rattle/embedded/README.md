# Freestanding reference backends

The [reference front end](../reference/README.md) compiles one Rattle file
against a supplied 32-bit target. The [driver](firmware.py) asks AnTT for
a candidate, packages that candidate as an ELF and a flat image, then asks
the kernel to check a certificate before publishing the files. The Python
driver is not the instruction selector.

The [circular buffer](cbuf/README.md) demonstrates function-level verification.
One Rattle library and one AnTT FIFO specification cover both RV32IM and
Cortex-M0. Each target also checks every single interruption of push by pop
and vice versa, and replays the experiment via QEMU's debugger.

- [Frontend](src/Frontend.antt) produces a linked MIR program.
  [Codegen](src/Codegen.antt) and [Addressed](src/Addressed.antt) traverse
  its functions using an architecture's [instruction operations](src/Emitter.antt).
  Both internal ABIs store locals on the stack, pass arguments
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
- For a [word input](src/Words.antt), the [generator](symbolic.py) uses a
  linked [MIR outline](src/Plan.antt) to propose a proof for every `u32`.
  Each path has to reconstruct the [source trace](src/Trace.antt), including
  [calls](src/AggregateCalls.antt), [loops](src/Loop.antt), [storage](src/Storage.antt)
  and [aggregate layouts](src/Aggregates.antt). The [layout](src/Layout.antt)
  keeps the target's maximum integer alignment. All paths must also prove
  the [contract](src/Contracts.antt) and [resource bounds](src/Budget.antt).
- The [machine path](src/Route.antt) splits execution at selected operations.
  A target walker identifies candidate instruction positions; the proof
  must use the actual decoder to justify them. [Register equalities](src/Registers.antt)
  and [byte encodings](src/Encoding.antt) keep symbolic values usable across
  loads, stores and calls. Only the [exit check](src/Exit.antt) enumerates
  the 256 possible output bytes.

The [shared word cases](word_cases.py) run through each target's normal
integration tests. Each backend boots its own images in QEMU and checks
its own resource counts. The same invalid programs and tampered proofs
must fail on each target.

Each target supplies its own startup, encoders, relocations, instruction
selection, independent decoder, RAM model and boot checks. The word proofs
also require target-specific arithmetic and comparison proofs.
See [RV32IM](../rv32im/README.md) and [Cortex-M0](../cortexm0/README.md)
for build instructions, proof limits and a comparison on the same programs.
