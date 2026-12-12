// Differential testing against the host CPU.
//
// Each instruction encoding below is executed twice on the same random inputs: natively, inside
// a small generated function, and in the emulator. RAX, RCX, RDX and the status flags must match,
// except for flags the architecture leaves undefined for that instruction.
//
// The native harness only ever runs the fixed encodings listed in this file.
#if defined(__x86_64__) && defined(__linux__)

#include <cpuid.h>
#include <sys/mman.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "test.hpp"
#include "x64emu/emulator.hpp"

using namespace x64emu;

namespace {

struct State {
    std::uint64_t rax, rcx, rdx, flags;
};

constexpr std::uint64_t ALL = CF | PF | AF | ZF | SF | OF;

std::vector<std::uint8_t> hexbytes(const char* s) {
    std::vector<std::uint8_t> v;
    for (const char* p = s; *p;) {
        while (*p == ' ') ++p;
        if (!*p) break;
        v.push_back(static_cast<std::uint8_t>(std::strtoul(std::string(p, 2).c_str(), nullptr, 16)));
        p += 2;
    }
    return v;
}

// Native runner: loads RAX/RCX/RDX/RFLAGS from a State, executes the instruction, stores back.
class Native {
public:
    explicit Native(const std::vector<std::uint8_t>& insn) {
        std::vector<std::uint8_t> code = hexbytes("53 48 89 fb 48 8b 03 48 8b 4b 08 48 8b 53 10 ff 73 18 9d");
        code.insert(code.end(), insn.begin(), insn.end());
        auto tail = hexbytes("9c 8f 43 18 48 89 03 48 89 4b 08 48 89 53 10 5b c3");
        code.insert(code.end(), tail.begin(), tail.end());
        mem_ = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        // the code starts 16 bytes into the page: clang's -fsanitize=function reads the 8 bytes
        // in front of every indirectly called function
        std::memcpy(static_cast<char*>(mem_) + 16, code.data(), code.size());
        mprotect(mem_, 4096, PROT_READ | PROT_EXEC);
    }
    ~Native() { munmap(mem_, 4096); }
#if defined(__clang__)
    __attribute__((no_sanitize("function")))
#endif
    void run(State& s) const {
        reinterpret_cast<void (*)(State*)>(static_cast<char*>(mem_) + 16)(&s);
    }

private:
    void* mem_;
};

std::uint64_t rng_state = 0x243f6a8885a308d3ull;
std::uint64_t rnd() {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}

std::uint64_t interesting() {
    static constexpr std::uint64_t special[] = {
        0, 1, 2, ~0ull, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff, 0x10000, 0x7fffffff, 0x80000000,
        0xffffffff, 0x100000000ull, 0x7fffffffffffffffull, 0x8000000000000000ull, 0xfffffffffffffffeull, 0x5555555555555555ull};
    switch (rnd() % 4) {
        case 0: return special[rnd() % (sizeof special / sizeof *special)];
        case 1: return rnd() % 72;   // small values: shift counts, bit indices
        default: return rnd();
    }
}

enum Kind { Normal, ShiftCl, RotateCl, RotateCarry, DoubleShift, Div, Idiv, BitScan, NoFlags };

struct Case {
    const char* name;
    const char* bytes;
    std::uint64_t defined;   // flags compared when the instruction changes flags
    Kind kind = Normal;
    int size = 8;            // operand size, for shift and division rules
};

// clang-format off
const Case kCases[] = {
    {"add r64", "48 01 c8", ALL}, {"add r32", "01 c8", ALL}, {"add r16", "66 01 c8", ALL}, {"add r8", "00 c8", ALL},
    {"adc r64", "48 11 c8", ALL}, {"adc r32", "11 c8", ALL}, {"adc r16", "66 11 c8", ALL}, {"adc r8", "10 c8", ALL},
    {"sub r64", "48 29 c8", ALL}, {"sub r32", "29 c8", ALL}, {"sub r16", "66 29 c8", ALL}, {"sub r8", "28 c8", ALL},
    {"sbb r64", "48 19 c8", ALL}, {"sbb r32", "19 c8", ALL}, {"sbb r16", "66 19 c8", ALL}, {"sbb r8", "18 c8", ALL},
    {"cmp r64", "48 39 c8", ALL}, {"cmp r8", "38 c8", ALL}, {"cmp ah,ch", "38 ec", ALL},
    {"and r64", "48 21 c8", ALL & ~AF}, {"and r32", "21 c8", ALL & ~AF}, {"and r8", "20 c8", ALL & ~AF},
    {"or r64", "48 09 c8", ALL & ~AF}, {"or r16", "66 09 c8", ALL & ~AF}, {"xor r64", "48 31 c8", ALL & ~AF},
    {"xor r32", "31 c8", ALL & ~AF}, {"test r64", "48 85 c8", ALL & ~AF}, {"test r8", "84 c8", ALL & ~AF},
    {"add imm8", "48 83 c0 80", ALL}, {"sub imm32", "48 2d 00 00 00 80", ALL}, {"and imm32", "25 f0 f0 0f 00", ALL & ~AF},
    {"inc r64", "48 ff c0", ALL}, {"inc r32", "ff c0", ALL}, {"inc r16", "66 ff c0", ALL}, {"inc r8", "fe c0", ALL},
    {"dec r64", "48 ff c8", ALL}, {"dec r32", "ff c8", ALL}, {"dec r16", "66 ff c8", ALL}, {"dec r8", "fe c8", ALL},
    {"neg r64", "48 f7 d8", ALL}, {"neg r32", "f7 d8", ALL}, {"neg r16", "66 f7 d8", ALL}, {"neg r8", "f6 d8", ALL},
    {"not r64", "48 f7 d0", ALL}, {"not r8", "f6 d0", ALL},
    {"shl r64,cl", "48 d3 e0", 0, ShiftCl, 8}, {"shl r32,cl", "d3 e0", 0, ShiftCl, 4}, {"shl r16,cl", "66 d3 e0", 0, ShiftCl, 2}, {"shl r8,cl", "d2 e0", 0, ShiftCl, 1},
    {"shr r64,cl", "48 d3 e8", 0, ShiftCl, 8}, {"shr r32,cl", "d3 e8", 0, ShiftCl, 4}, {"shr r16,cl", "66 d3 e8", 0, ShiftCl, 2}, {"shr r8,cl", "d2 e8", 0, ShiftCl, 1},
    {"sar r64,cl", "48 d3 f8", 0, ShiftCl, 8}, {"sar r32,cl", "d3 f8", 0, ShiftCl, 4}, {"sar r16,cl", "66 d3 f8", 0, ShiftCl, 2}, {"sar r8,cl", "d2 f8", 0, ShiftCl, 1},
    {"shl r64,1", "48 d1 e0", ALL & ~AF}, {"shr r32,1", "d1 e8", ALL & ~AF}, {"sar r8,1", "d0 f8", ALL & ~AF},
    {"shl r64,imm", "48 c1 e0 05", CF | PF | ZF | SF}, {"sar r32,imm", "c1 f8 1f", CF | PF | ZF | SF},
    {"rol r64,cl", "48 d3 c0", 0, RotateCl, 8}, {"rol r32,cl", "d3 c0", 0, RotateCl, 4}, {"rol r16,cl", "66 d3 c0", 0, RotateCl, 2}, {"rol r8,cl", "d2 c0", 0, RotateCl, 1},
    {"ror r64,cl", "48 d3 c8", 0, RotateCl, 8}, {"ror r32,cl", "d3 c8", 0, RotateCl, 4}, {"ror r16,cl", "66 d3 c8", 0, RotateCl, 2}, {"ror r8,cl", "d2 c8", 0, RotateCl, 1},
    {"rcl r64,cl", "48 d3 d0", 0, RotateCarry, 8}, {"rcl r32,cl", "d3 d0", 0, RotateCarry, 4}, {"rcl r16,cl", "66 d3 d0", 0, RotateCarry, 2}, {"rcl r8,cl", "d2 d0", 0, RotateCarry, 1},
    {"rcr r64,cl", "48 d3 d8", 0, RotateCarry, 8}, {"rcr r32,cl", "d3 d8", 0, RotateCarry, 4}, {"rcr r16,cl", "66 d3 d8", 0, RotateCarry, 2}, {"rcr r8,cl", "d2 d8", 0, RotateCarry, 1},
    {"shld r64,cl", "48 0f a5 d0", 0, DoubleShift, 8}, {"shrd r64,cl", "48 0f ad d0", 0, DoubleShift, 8},
    {"shld r32,cl", "0f a5 d0", 0, DoubleShift, 4}, {"shrd r32,cl", "0f ad d0", 0, DoubleShift, 4},
    {"imul r64,r64", "48 0f af c1", CF | OF}, {"imul r32,r32", "0f af c1", CF | OF}, {"imul r16,r16", "66 0f af c1", CF | OF},
    {"imul r64,r64,imm8", "48 6b c1 f9", CF | OF}, {"imul r32,r32,imm32", "69 c1 39 30 00 80", CF | OF},
    {"mul r64", "48 f7 e1", CF | OF}, {"mul r32", "f7 e1", CF | OF}, {"mul r16", "66 f7 e1", CF | OF}, {"mul r8", "f6 e1", CF | OF},
    {"imul r64 (1 op)", "48 f7 e9", CF | OF}, {"imul r32 (1 op)", "f7 e9", CF | OF}, {"imul r8 (1 op)", "f6 e9", CF | OF},
    {"div r64", "48 f7 f1", 0, Div, 8}, {"div r32", "f7 f1", 0, Div, 4}, {"div r16", "66 f7 f1", 0, Div, 2}, {"div r8", "f6 f1", 0, Div, 1},
    {"idiv r64", "48 f7 f9", 0, Idiv, 8}, {"idiv r32", "f7 f9", 0, Idiv, 4}, {"idiv r16", "66 f7 f9", 0, Idiv, 2}, {"idiv r8", "f6 f9", 0, Idiv, 1},
    {"bsf r64", "48 0f bc c1", ZF, BitScan}, {"bsr r64", "48 0f bd c1", ZF, BitScan}, {"bsf r32", "0f bc c1", ZF, BitScan},
    {"popcnt r64", "f3 48 0f b8 c1", ALL}, {"popcnt r16", "66 f3 0f b8 c1", ALL},
    {"tzcnt r64", "f3 48 0f bc c1", CF | ZF}, {"tzcnt r32", "f3 0f bc c1", CF | ZF},
    {"lzcnt r64", "f3 48 0f bd c1", CF | ZF}, {"lzcnt r16", "66 f3 0f bd c1", CF | ZF},
    {"bt r64,r64", "48 0f a3 c8", CF}, {"bts r64,r64", "48 0f ab c8", CF}, {"btr r32,r32", "0f b3 c8", CF}, {"btc r16,r16", "66 0f bb c8", CF},
    {"bt r64,imm", "48 0f ba e0 3f", CF}, {"btc r32,imm", "0f ba f8 21", CF},
    {"xadd r64", "48 0f c1 c8", ALL}, {"xadd r8", "0f c0 c8", ALL}, {"cmpxchg r64", "48 0f b1 d1", ALL}, {"cmpxchg r32", "0f b1 d1", ALL},
    {"xchg rax,rcx", "48 91", ALL}, {"xchg r8", "86 c8", ALL}, {"bswap r64", "48 0f c8", ALL}, {"bswap r32", "0f c8", ALL},
    {"cbw", "66 98", ALL}, {"cwde", "98", ALL}, {"cdqe", "48 98", ALL}, {"cwd", "66 99", ALL}, {"cdq", "99", ALL}, {"cqo", "48 99", ALL},
    {"movsx r64,r8", "48 0f be c1", ALL}, {"movsx r32,r16", "0f bf c1", ALL}, {"movzx r32,r16", "0f b7 c1", ALL},
    {"movsxd", "48 63 c1", ALL}, {"mov r32 (zero-extends)", "89 c8", ALL}, {"mov r16", "66 89 c8", ALL}, {"mov ah,cl", "88 cc", ALL},
    {"lea", "48 8d 44 91 10", ALL}, {"lea r32", "8d 44 51 f0", ALL},
    {"lahf", "9f", ALL}, {"sahf", "9e", ALL}, {"clc", "f8", ALL}, {"stc", "f9", ALL}, {"cmc", "f5", ALL},
    {"cmovo", "48 0f 40 c1", ALL}, {"cmovno", "48 0f 41 c1", ALL}, {"cmovb", "48 0f 42 c1", ALL}, {"cmovae", "48 0f 43 c1", ALL},
    {"cmove", "48 0f 44 c1", ALL}, {"cmovne", "48 0f 45 c1", ALL}, {"cmovbe", "48 0f 46 c1", ALL}, {"cmova", "48 0f 47 c1", ALL},
    {"cmovs", "48 0f 48 c1", ALL}, {"cmovns", "48 0f 49 c1", ALL}, {"cmovp", "48 0f 4a c1", ALL}, {"cmovnp", "48 0f 4b c1", ALL},
    {"cmovl", "48 0f 4c c1", ALL}, {"cmovge", "48 0f 4d c1", ALL}, {"cmovle", "48 0f 4e c1", ALL}, {"cmovg", "48 0f 4f c1", ALL},
    {"cmovne r32 (zero-extends when false)", "0f 45 c1", ALL},
    {"seto", "0f 90 c1", ALL}, {"setb", "0f 92 c1", ALL}, {"sete", "0f 94 c1", ALL}, {"setbe", "0f 96 c1", ALL},
    {"sets", "0f 98 c1", ALL}, {"setp", "0f 9a c1", ALL}, {"setl", "0f 9c c1", ALL}, {"setle", "0f 9e c1", ALL},
    {"setg", "0f 9f c1", ALL}, {"seta", "0f 97 c1", ALL},
};
// clang-format on

bool cpu_has(unsigned leaf, int reg, unsigned bit) {
    unsigned r[4] = {};
    if (!__get_cpuid_count(leaf, 0, &r[0], &r[1], &r[2], &r[3])) return false;
    return (r[reg] >> bit) & 1;
}

// Which flags are defined for this input, per the Intel SDM.
std::uint64_t defined_flags(const Case& c, const State& in) {
    const int bits = 8 * c.size;
    const unsigned count = static_cast<unsigned>(in.rcx & (c.size == 8 ? 0x3f : 0x1f));
    switch (c.kind) {
        case ShiftCl:
            if (count == 0) return ALL;   // unchanged
            if (count >= static_cast<unsigned>(bits)) return PF | ZF | SF;   // CF undefined for large counts
            return CF | PF | ZF | SF | (count == 1 ? OF : 0);
        case RotateCl:
            if (count == 0) return ALL;
            return CF | (count == 1 ? OF : 0) | PF | ZF | SF | AF;   // rotates leave SF ZF PF AF alone
        case RotateCarry:
            if (count == 0) return ALL;
            return CF | (count == 1 ? OF : 0) | PF | ZF | SF | AF;
        case DoubleShift:
            if (count == 0) return ALL;
            return CF | PF | ZF | SF | (count == 1 ? OF : 0);
        case Div: case Idiv: return 0;
        default: return c.defined;
    }
}

// Inputs that would fault natively (#DE) are adjusted or skipped.
bool fix_inputs(const Case& c, State& s) {
    const int sz = c.size;
    const std::uint64_t m = sz == 8 ? ~0ull : (1ull << (8 * sz)) - 1;
    if (c.kind == Div) {
        if ((s.rcx & m) == 0) s.rcx |= 1;
        const std::uint64_t d = s.rcx & m;
        if (sz == 1) {
            const std::uint64_t ah = ((s.rax >> 8) & 0xff) % d;
            s.rax = (s.rax & ~0xff00ull) | (ah << 8);
        } else {
            s.rdx = (s.rdx & ~m) | ((s.rdx & m) % d);
        }
        return true;
    }
    if (c.kind == Idiv) {
        if ((s.rcx & m) == 0) s.rcx |= 1;
        auto sx = [&](std::uint64_t v, int n) { return n >= 8 ? static_cast<__int128>(static_cast<std::int64_t>(v)) : static_cast<__int128>(static_cast<std::int64_t>(v << (64 - 8 * n)) >> (64 - 8 * n)); };
        __int128 dividend;
        if (sz == 1) dividend = sx(s.rax & 0xffff, 2);
        else if (sz == 8) dividend = static_cast<__int128>((static_cast<unsigned __int128>(s.rdx) << 64) | s.rax);
        else dividend = sx(((s.rdx & m) << (8 * sz)) | (s.rax & m), 2 * sz);
        const __int128 d = sx(s.rcx & m, sz);
        const __int128 q = dividend / d;
        const __int128 lim = static_cast<__int128>(1) << (8 * sz - 1);
        return q < lim && q >= -lim;
    }
    return true;
}

}  // namespace

TEST(differential_against_host_cpu) {
    const bool has_bmi = cpu_has(7, 1, 3);
    const bool has_lzcnt = cpu_has(0x80000001, 2, 5);
    const bool has_popcnt = cpu_has(1, 2, 23);
    int failures = 0;
    std::size_t runs = 0, encodings = 0;
    for (const Case& c : kCases) {
        const std::string name = c.name;
        if ((name.starts_with("tzcnt") && !has_bmi) || (name.starts_with("lzcnt") && !has_lzcnt) || (name.starts_with("popcnt") && !has_popcnt)) continue;
        ++encodings;
        auto bytes = hexbytes(c.bytes);
        Native native(bytes);
        Emulator emu(Options{});
        emu.memory().map(0x1000, 4096, kRead | kExec);
        emu.memory().poke(0x1000, bytes.data(), bytes.size());
        emu.memory().map(0x7000, 4096, kRead | kWrite);
        int case_failures = 0;
        for (int iter = 0; iter < 4000 && case_failures < 3; ++iter) {
            State in{interesting(), interesting(), interesting(), rnd() & ALL};
            if (!fix_inputs(c, in)) continue;
            State hw = in, em = in;
            native.run(hw);

            // emulate: reuse the emulator, reset its stop state through a fresh step
            Emulator e(Options{});
            e.memory().map(0x1000, 4096, kRead | kExec);
            e.memory().poke(0x1000, bytes.data(), bytes.size());
            Cpu& cpu = e.cpu();
            cpu.gpr[RAX] = in.rax;
            cpu.gpr[RCX] = in.rcx;
            cpu.gpr[RDX] = in.rdx;
            cpu.rflags = in.flags | 0x202;
            cpu.rip = 0x1000;
            e.step();
            em = {cpu.gpr[RAX], cpu.gpr[RCX], cpu.gpr[RDX], cpu.rflags};
            ++runs;

            const std::uint64_t fm = defined_flags(c, in);
            bool ok = e.stop_reason() == StopReason::Running && hw.rcx == em.rcx && hw.rdx == em.rdx &&
                      ((hw.flags ^ em.flags) & fm) == 0;
            // bsf/bsr leave the destination unchanged for a zero source on current CPUs, but the
            // SDM calls it undefined: only compare the destination for non-zero sources
            const bool skip_dest = c.kind == BitScan && (in.rcx & (name.find("r32") != std::string::npos ? 0xffffffffull : ~0ull)) == 0;
            if (!skip_dest) ok = ok && hw.rax == em.rax;
            if (!ok) {
                ++case_failures;
                std::printf("  %s: in rax=%llx rcx=%llx rdx=%llx fl=%llx\n    cpu rax=%llx rcx=%llx rdx=%llx fl=%llx\n    emu rax=%llx rcx=%llx rdx=%llx fl=%llx (%s %s)\n",
                            c.name, (unsigned long long)in.rax, (unsigned long long)in.rcx, (unsigned long long)in.rdx, (unsigned long long)in.flags,
                            (unsigned long long)hw.rax, (unsigned long long)hw.rcx, (unsigned long long)hw.rdx, (unsigned long long)(hw.flags & ALL),
                            (unsigned long long)em.rax, (unsigned long long)em.rcx, (unsigned long long)em.rdx, (unsigned long long)(em.flags & ALL),
                            stop_name(e.stop_reason()), e.stop_detail().c_str());
            }
        }
        failures += case_failures;
    }
    std::printf("  %zu encodings, %zu random executions compared with the host CPU\n", encodings, runs);
    CHECK_EQ(failures, 0);
}

#endif
