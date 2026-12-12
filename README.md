<div align="center">

# x64emu

**An x86-64 user-mode emulator for analyzing untrusted code without running it.**

Interprets shellcode and static Linux executables instruction by instruction, intercepts every
system call, and reports what the code tried to do, including the payloads it decoded in memory
along the way.

[![CI](https://github.com/aitanibadova-commits/x64emu/actions/workflows/ci.yml/badge.svg)](https://github.com/aitanibadova-commits/x64emu/actions/workflows/ci.yml)
![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C?logo=cplusplus)
![decoder](https://img.shields.io/badge/decoder-x64dis-6f42c1)
![license](https://img.shields.io/badge/license-MIT-blue)

</div>

---

## Why

Packed or encoded shellcode hides its real behavior until it runs. Running it on a real machine,
even in a VM, means trusting the isolation. x64emu runs it inside a CPU model instead:

- **No guest instruction is executed natively.** Each one is decoded with
  [x64dis](https://github.com/aitanibadova-commits/x64dis) and interpreted.
- **No system call reaches the host kernel.**
  - Files are never opened and sockets are never created.
  - `execve` never starts a process.
  - Each call is recorded with decoded arguments and answered with a plausible error or a fake
    result, so the code keeps going and shows its next step.
- **Self-modifying code is tracked.** Bytes the guest writes and later executes are reported as
  code layers, which are the decoded stages of a packer, and saved for further analysis.

## Example: a reverse-shell pattern

The test fixture for this scenario does: socket → connect → dup2 → execve.

```console
$ x64emu sample.bin
x64emu: sample.bin (raw code at 0x400000)
stopped: exit: status 3 after 25 instructions (25 unique addresses)

system calls and probes (5):
  insn       rip            call             result     details
  5          0x400011       socket           103        [network] domain=AF_INET, type=1, proto=0
  12         0x40002e       connect          -111       [network] fd=103, AF_INET 127.0.0.1:4444
  15         0x40003a       dup2             0          [network] oldfd=103, newfd=0  [standard stream redirected to fd 103: reverse-shell pattern]
  22         0x400053       execve           -13        [exec] path="/bin/sh", argv=[]
  25         0x40005f       exit             0          [process] status=3

behavior:
  - network: connect AF_INET 127.0.0.1:4444
  - redirects stdin/stdout/stderr to a socket (reverse shell pattern)
  - tries to execute: path="/bin/sh", argv=[]
```

## Example: unpacking a two-stage encoded payload

[`examples/two_stage.S`](examples/two_stage.S) works in three steps:

1. An XOR stub decodes a second stub.
2. The second stub decodes the final payload with a different scheme.
3. The final payload runs.

```console
$ x64emu --dump layers/ examples/two_stage.bin
stopped: exit: status 7 after 396 instructions (21 unique addresses)

stdout (6 bytes):
    stage3

code written at runtime and then executed (2 layers):
  layer 1: 0x400018-0x400058 (64 bytes), executed at 0x400018 after 259 instructions, written by code at 0x40000c
      0x400018  lea rdi, [rip+0xf]
      0x40001f  mov ecx, 0x2a
      0x400024  sub byte ptr [rdi], 0x7
      0x400027  inc rdi
      0x40002a  loop 0x400024
      0x40002c  jmp 0x40002e
      saved to layers/layer1-0x400018.bin
  layer 2: 0x40002e-0x400058 (42 bytes), executed at 0x40002e after 388 instructions, written by code at 0x400024
      0x40002e  mov eax, 0x1
      0x400033  mov edi, 0x1
      0x400038  lea rsi, [rip+0x13]
      0x40003f  mov edx, 0x6
      0x400044  syscall
      ...
```

How each layer is found:

- The emulator keeps a bitmap of every byte the guest has written.
- When execution reaches a written byte, the contiguous written range is snapshotted as a layer.
  Its bits are then cleared, so a later rewrite of the same memory counts as the next layer.
- The instruction that wrote the page is recorded as the layer's writer, which identifies the
  decoder loop.

`--json` emits the same report in machine-readable form, and `--trace` prints every instruction
with the registers and flags it changed:

```text
         4  00000040000e  xor byte ptr [rsi], al                       [-P--S-]
         5  000000400010  inc rsi                                      rsi=0x400018 [-P----]
         6  000000400013  loop 0x40000e                                rcx=0x3f
```

## Correctness

Instruction semantics are checked **differentially against the host CPU**:

- **172 instruction encodings** are covered: arithmetic with carry, logic, every shift and rotate
  including through-carry and double-precision, 1/2/3-operand multiply, signed and unsigned
  divide, bit scans and bit tests, `popcnt`/`tzcnt`/`lzcnt`, `xadd`, `cmpxchg`, all 16 `cmovcc`
  and the `setcc` forms, sign extensions and `lahf`/`sahf`. Each is tested at 8/16/32/64-bit
  operand sizes.
- Each encoding runs **~4,000 times on random and edge-case inputs**: 0, ±1, sign boundaries and
  shift counts past the operand width.
- Each run executes the same encoding natively in a small generated function and in the emulator.
  RAX, RCX, RDX and every flag the Intel SDM defines for that input must match.

That is about **680,000 comparisons per CI run**. The test has already caught a real
discrepancy: a 32-bit shift by a masked count of 0 leaves the flags alone but still
zero-extends the destination register.

Other tests:

- **Behavior:**
  - stack and calls, `rep` string instructions;
  - precise faults (`#DE`, writes to read-only pages, executing the stack);
  - self-modifying code, code generated into `mmap` memory;
  - decoded network and exec system calls;
  - memory and instruction limits.
- **Hostile input:** 3,000 random byte programs must each end with a clean stop reason, run under
  AddressSanitizer and UBSan in CI.
- **Programs:** the encoded examples, and a freestanding C program (a prime sieve built with
  `-nostdlib -static`) loaded as an ELF with a kernel-style initial stack.

## What is modeled

| Area | |
|---|---|
| **Memory** | Sparse 4 KiB pages with R/W/X permissions. Faults are precise: a faulting instruction changes no registers, and a write that spans pages is checked in full before any byte changes. Guest memory is capped (default 512 MiB). |
| **CPU** | 16 GPRs, RFLAGS with exact CF/PF/AF/ZF/SF/OF semantics, FS/GS base, 16 XMM registers |
| **Instructions** | Data movement, arithmetic and logic, multiply/divide, shifts and rotates, bit operations, `cmov`/`set`/`jcc`, calls and returns, `loop`, `rep` string operations, flag instructions, `cpuid`/`rdtsc`, and a core SSE2 integer subset |
| **System calls** | About 90 Linux syscalls are named and decoded: `read write open openat mmap mprotect brk socket connect bind dup2 execve ptrace getrandom arch_prctl uname`, and more. Memory syscalls are fully emulated inside the guest. Everything else is answered with fixed or fake values and never forwarded. |
| **Loading** | Raw code at any base, and static ELF (ET_EXEC and static PIE) with segment permissions, argv/envp and auxv (AT_PHDR, AT_ENTRY, AT_RANDOM, …) |
| **Determinism** | Time, `rdtsc`, `getrandom` and `cpuid` return fixed or instruction-count-based values, so two runs of the same input produce the same report |

Anti-analysis attempts are flagged in the report as well:

- `ptrace(PTRACE_TRACEME)` debugger checks;
- `cpuid` fingerprinting;
- setting the trap flag for single-stepping;
- RWX allocations;
- `mprotect` making written memory executable.

## Build

```sh
cmake -S . -B build && cmake --build build -j      # fetches x64dis v1.0.0
./build/x64emu-tests
./build/x64emu examples/xor_hello.bin

# against a local x64dis checkout, with sanitizers
cmake -S . -B build-asan -DX64EMU_SANITIZE=ON -DCMAKE_BUILD_TYPE=Debug \
      -DFETCHCONTENT_SOURCE_DIR_X64DIS=../x64dis

# rebuild the example payloads from source (binutils, Python 3, GCC)
examples/build.sh
```

## Layout

| File | |
|---|---|
| `src/memory.cpp` | Paged memory with permissions, limits, write hooks |
| `src/emulator.cpp` | Fetch/decode loop, instruction semantics, flag computation, self-modifying-code tracking, decoded-instruction cache invalidated on writes |
| `src/syscalls.cpp` | Linux syscall emulation and argument decoding (paths, argv, socket addresses, protections) |
| `src/loader.cpp` | Raw and static ELF loading, initial stack and auxiliary vector |
| `tools/main.cpp` | CLI and text/JSON reports, behavior summary |
| `tests/test_differential.cpp` | Native vs emulated comparison harness |
| `examples/` | XOR-encoded and two-stage payloads, and a freestanding C program, with sources and `build.sh` |

## Limitations

- **Static code only.**
  - Dynamically linked executables are rejected, because the dynamic loader is not emulated.
  - Static glibc binaries start up, but their CPUID-dispatched string functions use
    AVX2/SSE4.2 instructions beyond the supported SSE2 subset.
- **No x87/AVX, and no signals, threads or `fork`.** Those calls are reported and refused.
- **No hardware state outside the instruction stream.** Timing-based anti-emulation checks
  succeed, because time comes from the instruction count.
- **This is an analysis aid, not a security boundary proof.** It is written defensively: guest
  addresses are plain integers, accesses are bounds-checked, and CI runs fuzzing under
  sanitizers. Still, treat its output as evidence and confirm it with other tools.

## License

MIT
