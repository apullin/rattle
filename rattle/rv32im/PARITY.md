# RV32IM and x86 support

RV32IM has not reached parity with Rattle's x86 backend. The RV32 path uses
the reference front end and validates individual freestanding images. The
x86 backend is integrated into the self-hosted compiler, program logic,
library and Linux runtime.

The [Cortex-M0 backend](../cortexm0/README.md) now shares the RV32IM
reference front end, MIR witnesses, main contracts and symbolic word
fragment. Both run the same [portable word cases](../embedded/word_cases.py)
through their own instruction proofs, ELF loaders and QEMU boards. Image
sizes, stack alignment, instruction limits reached by a program and board
interfaces can differ. The native compiler gaps below apply to both.

| Capability | RV32IM status | x86 comparison |
| --- | --- | --- |
| Integer code and control flow | 8/16/32-bit integers, booleans, loops, matches, direct calls and recursion | The native compiler also supports wider integers, floating point and SIMD |
| Addressable data | Stack arrays, tuples, ordinary structs and enums, aggregate arguments and returns; universal word proofs include nested aggregates with `u8`/`u16`/`u32`/`bool`/unit/reference leaves and bounded input-derived indices | Native support includes the broader language and library types and general indexing |
| References | Shared and mutable references to scalars, aggregates, fields and array elements; universal word proofs include calls and returned references | The reference front end does not supply the native borrow/move checker and its generated safety proofs |
| Source contracts | A source-bound natural-number fragment of main's `requires`/`ensures`; main's termination attributes | Native contracts include arbitrary AnTT specifications, helper contracts, loop invariants, models and proof modules |
| Input coverage | Closed programs and every byte; symbolic proofs for every word in the supported scalar, reference and aggregate fragment; branches and selected array indices share a 32-path limit | Native verification is modular and is not limited to these entry signatures or a bounded path expansion |
| Executable safety and termination | Every admitted image has a finite checked decoder execution for every admitted input and every initial register/stack content; competing prefixes cannot fault or continue indefinitely | The native backend has a general refinement theorem, including infinite executions and fairness |
| MIR connection | Each admitted target result has a permitted linked MIR execution | The native theorem requires verified MIR and preserves its claims; RV32 has no general compiler correctness theorem or universal MIR safety proof |
| Resource bounds | Checked instruction and peak-stack bounds for every input | The native theorem permits stack exhaustion at calls and does not bound execution time; the RV32 bounds apply only to its smaller admitted fragment |
| ABI and linking | Internal ABI, up to eight argument registers, hidden aggregate result pointer, one generated ELF segment | Native linking, platform ABI, generic dispatch and the runtime are not ported |
| Library and runtime | One source file, stack storage, one hart on QEMU virt | No RV32 standard library, allocator, statics, threads, atomics, interrupts or peripheral API |
| Build integration | `rv32.py`, AnTT and QEMU; a GitHub Actions workflow checks the proofs, integration suite and example firmware | No RV32 target in the native `rattle` command or Bazel compiler rules |
| Physical hardware | QEMU validation of the modeled instruction subset and memory map | Real RV32 boards need their own startup, memory map, output mechanism and model; [Cortex-M0](../cortexm0/README.md) has a separate QEMU backend |

The RV32 contract parser, reference lowering, MIR definitions, decoder,
board model and driver are part of its trusted base. The contract parser
interprets a restricted fragment; it does not invoke the native compiler's
AnTT contract elaborator. Unsupported claims are rejected. The checked
Boolean-to-proposition lemmas and generated certificates do not prove that
this parser agrees with AnTT on every possible source expression.

The next substantial parity work is native compiler and proof-pipeline
integration, signed and wider symbolic integer proofs and general indexing,
then support for the library's types, generics, traits and runtime. A board
runtime is a separate piece of that work. The [integration suite](test_rv32.py) exercises the
currently supported boundaries, including rejection and certificate
tampering; it is not a parity verdict.
