#pragma once

#include <array>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <memory>
#include <string_view>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

#include "x64dis/decoder.hpp"
#include "x64emu/memory.hpp"

namespace x64emu {

enum Flag : std::uint64_t {
    CF = 1ull << 0, PF = 1ull << 2, AF = 1ull << 4, ZF = 1ull << 6,
    SF = 1ull << 7, TF = 1ull << 8, DF = 1ull << 10, OF = 1ull << 11,
};
constexpr std::uint64_t kStatusFlags = CF | PF | AF | ZF | SF | OF;

enum Gpr { RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15 };

struct Cpu {
    std::array<std::uint64_t, 16> gpr{};
    std::uint64_t rip = 0;
    std::uint64_t rflags = 0x202;   // bit 1 is always set, IF set
    std::uint64_t fs_base = 0, gs_base = 0;
    std::array<std::array<std::uint8_t, 16>, 16> xmm{};
};

enum class StopReason {
    Running,
    Exit,                 // exit / exit_group
    Halt,                 // hlt
    Breakpoint,           // int3
    Fault,                // page fault, #DE, #GP-like conditions
    InvalidInstruction,   // undecodable bytes or ud2
    Unsupported,          // valid instruction the emulator does not implement
    InstructionLimit,
};
const char* stop_name(StopReason r);

struct SyscallEvent {
    std::uint64_t index = 0;        // instruction count when it happened
    std::uint64_t rip = 0;
    std::uint64_t number = 0;
    std::string name;
    std::string detail;             // decoded arguments
    std::int64_t result = 0;
    std::string tag;                // "", "network", "exec", "memory", "file", "process", ...
};

// Code that was written by the guest and then executed: an unpacking / decryption stage.
struct CodeLayer {
    int number = 0;
    std::uint64_t first_exec = 0;           // address of the first executed written byte
    std::uint64_t start = 0, end = 0;       // extent of the contiguous written range
    std::uint64_t writer_rip = 0;           // last instruction that wrote into it
    std::uint64_t at_instruction = 0;
    std::vector<std::uint8_t> bytes;        // snapshot at the moment of execution
};

struct Options {
    std::uint64_t max_instructions = 50'000'000;
    std::size_t max_memory = 512ull << 20;
    bool trace = false;
    std::FILE* trace_out = stderr;
    std::uint64_t trace_limit = 1'000'000;
    std::string stdin_data;
    std::size_t max_output = 1 << 20;
};

class Emulator {
public:
    explicit Emulator(Options opts = {});

    Memory& memory() { return mem_; }
    const Memory& memory() const { return mem_; }
    Cpu& cpu() { return cpu_; }
    const Cpu& cpu() const { return cpu_; }

    // Execute until the guest stops. Never executes guest code natively.
    StopReason run();
    // Execute one instruction; returns false once stopped.
    bool step();

    // Start tracking self-modifying code: writes from now on mark bytes as "written".
    void begin_tracking();

    // Results
    StopReason stop_reason() const { return stop_; }
    const std::string& stop_detail() const { return stop_detail_; }
    int exit_code() const { return exit_code_; }
    std::uint64_t instruction_count() const { return icount_; }
    const std::string& stdout_data() const { return out_; }
    const std::string& stderr_data() const { return err_; }
    const std::vector<SyscallEvent>& syscalls() const { return syscalls_; }
    const std::vector<CodeLayer>& layers() const { return layers_; }
    const std::map<std::string, std::uint64_t>& unsupported() const { return unsupported_; }
    std::size_t unique_addresses() const { return visited_.size(); }

    // Memory layout managed by the loader and used by brk/mmap.
    std::uint64_t brk_start = 0, brk_end = 0;
    std::uint64_t mmap_hint = 0x7f0000000000ull;

    std::uint64_t pid = 4242;

    // ---- extension points used by OS layers (see windows.hpp) ----
    enum class Os { Linux, Windows };
    Os os = Os::Linux;                       // selects the system-call personality
    std::shared_ptr<void> os_state;          // owned OS-layer state

    // A host-side handler that runs instead of guest code when rip reaches `addr`
    // (API emulation). The handler must set rip (normally by popping the return address).
    using Hook = std::function<void(Emulator&)>;
    void add_hook(std::uint64_t addr, Hook hook) { hooks_[addr] = std::move(hook); }
    bool has_hook(std::uint64_t addr) const { return hooks_.count(addr) > 0; }

    void record(SyscallEvent ev) {
        if (syscalls_.size() < 100000) syscalls_.push_back(std::move(ev));
    }
    void write_output(std::string_view data, bool to_stderr = false) {
        std::string& sink = to_stderr ? err_ : out_;
        if (sink.size() < opts_.max_output) sink.append(data.substr(0, opts_.max_output - sink.size()));
    }
    void finish(StopReason r, std::string detail = {}, int exit_code = 0) {
        exit_code_ = exit_code;
        stop(r, std::move(detail));
    }
    std::uint64_t current_rip() const { return current_rip_; }

private:
    friend struct Exec;
    void stop(StopReason r, std::string detail = {});
    void execute(const x64dis::Instruction& insn);
    void do_syscall();
    void check_written_code(std::uint64_t addr, std::size_t len);
    void trace_line(const x64dis::Instruction& insn, const Cpu& before);

    Options opts_;
    Memory mem_;
    Cpu cpu_;
    StopReason stop_ = StopReason::Running;
    std::string stop_detail_;
    int exit_code_ = 0;
    std::uint64_t icount_ = 0;
    std::string out_, err_;
    std::size_t stdin_pos_ = 0;
    std::vector<SyscallEvent> syscalls_;
    std::vector<CodeLayer> layers_;
    std::map<std::string, std::uint64_t> unsupported_;
    std::unordered_map<std::uint64_t, std::uint8_t> visited_;
    std::uint64_t rng_ = 0x853c49e6748fea9bull;
    int next_fd_ = 3;

    // self-modifying code tracking: page number -> written-byte bitmap
    bool tracking_ = false;
    std::unordered_map<std::uint64_t, std::vector<bool>> written_;
    std::unordered_map<std::uint64_t, std::uint64_t> page_writer_;
    std::uint64_t current_rip_ = 0;

    std::unordered_map<std::uint64_t, Hook> hooks_;
    void windows_syscall();

    // decoded-instruction cache, invalidated by writes to the page
    std::unordered_map<std::uint64_t, x64dis::Instruction> icache_;
    std::unordered_map<std::uint64_t, std::vector<std::uint64_t>> icache_pages_;
};

}  // namespace x64emu
