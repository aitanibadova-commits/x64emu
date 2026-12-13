// Windows user-mode emulation: PE loading, CRT start-up, API hooks, TEB/PEB/loader structures.
// The MinGW-built fixtures are optional; the hand-assembled shellcode tests always run.
#include <cstdint>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <vector>

#include "test.hpp"
#include "x64emu/emulator.hpp"
#include "x64emu/loader.hpp"
#include "x64emu/windows.hpp"

using namespace x64emu;

namespace {
std::vector<std::uint8_t> fixture(const std::string& name) {
    std::ifstream in(std::string(X64EMU_WIN_FIXTURES) + "/" + name, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

const SyscallEvent* find(const Emulator& emu, const std::string& name) {
    for (const auto& s : emu.syscalls())
        if (s.name == name) return &s;
    return nullptr;
}
}  // namespace

TEST(windows_shellcode_sees_teb_peb_and_direct_syscalls_are_logged) {
    const std::vector<std::uint8_t> code = {
        0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,   // mov rax, gs:[0x60]       (PEB)
        0x0f, 0xb6, 0x58, 0x02,                                  // movzx ebx, byte [rax+2]  (BeingDebugged)
        0x65, 0x48, 0x8b, 0x0c, 0x25, 0x30, 0x00, 0x00, 0x00,   // mov rcx, gs:[0x30]       (TEB self pointer)
        0x65, 0x48, 0x3b, 0x0c, 0x25, 0x30, 0x00, 0x00, 0x00,   // cmp rcx, gs:[0x30]
        0x75, 0x0f,                                              // jne fail
        0x4c, 0x8b, 0xd1,                                        // mov r10, rcx
        0xb8, 0x18, 0x00, 0x00, 0x00,                            // mov eax, 0x18 (NtAllocateVirtualMemory)
        0x0f, 0x05,                                              // syscall
        0x8d, 0x43, 0x05,                                        // lea eax, [rbx+5]
        0xc3,                                                    // ret: back into the exit stub
        0x90,
        0xb8, 0x63, 0x00, 0x00, 0x00, 0xc3,                      // fail: mov eax, 99; ret
    };
    Emulator emu;
    load_windows_shellcode(emu, code, 0x400000);
    emu.run();
    CHECK(emu.stop_reason() == StopReason::Exit);
    CHECK_EQ(emu.exit_code(), 5);
    const SyscallEvent* direct = find(emu, "direct syscall");
    CHECK(direct != nullptr);
    if (direct) {
        CHECK_EQ(direct->number, 0x18u);
        CHECK_EQ(direct->tag, std::string("evasion"));
    }
}

TEST(windows_shellcode_with_bad_pointer_faults_cleanly) {
    const std::vector<std::uint8_t> code = {0x48, 0x8b, 0x04, 0x25, 0x08, 0x00, 0x00, 0x00, 0xc3};   // mov rax, [8]; ret
    Emulator emu;
    load_windows_shellcode(emu, code, 0x400000);
    emu.run();
    CHECK(emu.stop_reason() == StopReason::Fault);
}

TEST(pe_detection) {
    CHECK(!is_pe({}));
    CHECK(!is_pe({'M', 'Z'}));
    std::vector<std::uint8_t> fake(0x100, 0);
    fake[0] = 'M';
    fake[1] = 'Z';
    fake[0x3c] = 0x80;
    CHECK(!is_pe(fake));
    fake[0x80] = 'P';
    fake[0x81] = 'E';
    CHECK(is_pe(fake));
    Emulator emu;
    bool rejected = false;
    try {
        load_pe(emu, fake, "fake.exe");
    } catch (const LoadError&) {
        rejected = true;
    }
    CHECK(rejected);
}

TEST(mingw_hello_runs_through_crt_startup) {
    const auto file = fixture("hello.exe");
    if (file.empty()) return;   // no MinGW-w64 on this machine
    CHECK(is_pe(file));
    Emulator emu;
    load_pe(emu, file, "hello.exe one two");
    emu.run();
    CHECK(emu.stop_reason() == StopReason::Exit);
    CHECK_EQ(emu.exit_code(), 7);
    CHECK_EQ(emu.stdout_data(), std::string("hello from windows, 3 args, pi=3.142\n"));
    CHECK_EQ(emu.stderr_data(), std::string("to stderr beef\n"));
}

TEST(mingw_behavior_sample_is_reported) {
    const auto file = fixture("behavior.exe");
    if (file.empty()) return;
    Emulator emu;
    load_pe(emu, file, "behavior.exe");
    emu.run();
    CHECK(emu.stop_reason() == StopReason::Exit);
    CHECK_EQ(emu.exit_code(), 0);
    CHECK_EQ(emu.stdout_data(), std::string("answer=42\n"));
    CHECK_EQ(emu.layers().size(), 1u);

    const SyscallEvent* reg = find(emu, "advapi32!RegSetValueExA");
    CHECK(reg != nullptr);
    if (reg) {
        CHECK(reg->detail.find("HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x64emuTest") != std::string::npos);
        CHECK(reg->detail.find("[autostart location]") != std::string::npos);
    }
    const SyscallEvent* conn = find(emu, "ws2_32!connect");
    CHECK(conn != nullptr);
    if (conn) CHECK(conn->detail.find("127.0.0.1:4444") != std::string::npos);
    const SyscallEvent* dl = find(emu, "urlmon!URLDownloadToFileA");
    CHECK(dl != nullptr);
    if (dl) CHECK(dl->detail.find("http://example.com/payload.bin") != std::string::npos);
    const SyscallEvent* alloc = find(emu, "kernel32!VirtualAlloc");
    CHECK(alloc != nullptr);
    if (alloc) CHECK(alloc->detail.find("PAGE_EXECUTE_READWRITE") != std::string::npos);
    const SyscallEvent* mutex = find(emu, "kernel32!CreateMutexA");
    CHECK(mutex != nullptr);
    if (mutex) CHECK(mutex->detail.find("x64emu-test-mutex") != std::string::npos);
    CHECK(find(emu, "kernel32!IsDebuggerPresent") != nullptr);
    const SyscallEvent* gpa = find(emu, "kernel32!GetProcAddress");
    CHECK(gpa != nullptr);
    if (gpa) CHECK_EQ(gpa->detail, std::string("kernel32.dll!WinExec"));
    const SyscallEvent* exec = find(emu, "kernel32!WinExec");
    CHECK(exec != nullptr);
    if (exec) CHECK(exec->detail.find("calc.exe") != std::string::npos);
}

TEST(peb_walking_shellcode_finds_exports) {
    const auto code = fixture("peb_walk.bin");
    if (code.empty()) return;
    Emulator emu;
    load_windows_shellcode(emu, code, 0x400000);
    emu.run();
    CHECK(emu.stop_reason() == StopReason::Exit);
    CHECK_EQ(emu.exit_code(), 42);
    const SyscallEvent* exec = find(emu, "kernel32!WinExec");
    CHECK(exec != nullptr);
    if (exec) CHECK(exec->detail.find("calc.exe") != std::string::npos);
    CHECK(find(emu, "kernel32!ExitProcess") != nullptr);
}

TEST(corrupted_pe_files_never_crash_the_loader) {
    const auto file = fixture("hello.exe");
    if (file.empty()) return;
    std::mt19937 rng(1234);
    for (int round = 0; round < 300; ++round) {
        auto f = file;
        const int flips = 1 + static_cast<int>(rng() % 8);
        for (int k = 0; k < flips; ++k) {
            const std::size_t at = rng() % std::min<std::size_t>(f.size(), 0x600);   // headers, directories, section table
            f[at] = static_cast<std::uint8_t>(rng());
        }
        Options opts;
        opts.max_instructions = 200000;
        Emulator emu(opts);
        try {
            load_pe(emu, f, "fuzz.exe");
        } catch (const LoadError&) {
            continue;
        } catch (const std::exception&) {
            continue;   // e.g. memory limits: still a clean, reported failure
        }
        emu.run();
        CHECK(emu.stop_reason() != StopReason::Running);
    }
}
