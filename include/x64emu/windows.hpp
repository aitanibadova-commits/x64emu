#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "x64emu/emulator.hpp"

namespace x64emu {

// Windows (x64) user-mode environment.
//
// The emulator gets a TEB and PEB (gs:[0x30], gs:[0x60]), loader lists in PEB->Ldr, and fake
// system DLLs (ntdll, kernel32, user32, advapi32, ws2_32, wininet, urlmon, shell32, msvcrt...)
// whose real export tables point at stubs. A call into a stub runs a host-side handler: about
// 200 APIs are emulated and every security-relevant call (files, registry, processes,
// network, memory protection, injection, anti-debugging) is recorded. Unknown APIs are recorded
// and return 0. No Windows API is ever called for real.

bool is_pe(const std::vector<std::uint8_t>& file);

// Maps a 64-bit PE executable at its preferred base, resolves its imports to the emulated DLLs,
// prepares TLS, and arranges for TLS callbacks and then the entry point to run.
void load_pe(Emulator& emu, const std::vector<std::uint8_t>& file, const std::string& command_line);

// Raw shellcode in a Windows process environment (PEB walking and export parsing work).
void load_windows_shellcode(Emulator& emu, const std::vector<std::uint8_t>& code, std::uint64_t base);

}  // namespace x64emu
