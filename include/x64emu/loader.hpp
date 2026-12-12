#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

#include "x64emu/emulator.hpp"

namespace x64emu {

struct LoadError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct RawOptions {
    std::uint64_t base = 0x400000;
    std::uint64_t entry_offset = 0;
    std::uint8_t perm = kRead | kWrite | kExec;   // shellcode usually runs from RWX memory
};

// Maps a flat code blob (shellcode, a dumped payload) and an 1 MiB stack.
void load_raw(Emulator& emu, const std::vector<std::uint8_t>& code, const RawOptions& opt = {});

// Maps a statically linked x86-64 ELF executable (ET_EXEC or static PIE) with its segment
// permissions, builds the initial stack (argc, argv, envp, auxv) like the kernel does and
// points rip at the entry. Dynamically linked binaries (PT_INTERP) are rejected: the dynamic
// loader is not emulated.
void load_elf(Emulator& emu, const std::vector<std::uint8_t>& file, const std::vector<std::string>& argv,
              const std::vector<std::string>& envp = {"PATH=/usr/bin:/bin", "HOME=/sandbox"});

bool is_elf(const std::vector<std::uint8_t>& file);

}  // namespace x64emu
