// Behavioural tests on small assembled programs (sources in the comments).
#include <cstring>
#include <string>
#include <vector>

#include "test.hpp"
#include "x64emu/emulator.hpp"
#include "x64emu/loader.hpp"

using namespace x64emu;

namespace {

std::vector<std::uint8_t> hex(const char* s) {
    std::vector<std::uint8_t> v;
    for (const char* p = s; *p;) {
        while (*p == ' ') ++p;
        if (!*p) break;
        v.push_back(static_cast<std::uint8_t>(std::strtoul(std::string(p, 2).c_str(), nullptr, 16)));
        p += 2;
    }
    return v;
}

struct Run {
    Emulator emu;
    explicit Run(const char* code, Options o = {}) : emu(o) {
        load_raw(emu, hex(code));
        emu.run();
    }
    std::uint64_t reg(int r) const { return emu.cpu().gpr[r]; }
};

}  // namespace

// mov rax, 5 ; call f ; add rax, 100 ; hlt ; f: imul rax, rax, 3 ; ret
TEST(call_and_ret) {
    Run r("48 c7 c0 05 00 00 00 e8 05 00 00 00 48 83 c0 64 f4 48 6b c0 03 c3");
    CHECK(r.emu.stop_reason() == StopReason::Halt);
    CHECK_EQ(r.reg(RAX), 115ull);
}

// strlen with repne scasb over "hello, world"
TEST(repne_scasb_strlen) {
    Run r("48 8d 3d 16 00 00 00 31 c0 48 c7 c1 ff ff ff ff fc f2 ae 48 f7 d1 48 ff c9 48 89 c8 f4 "
          "68 65 6c 6c 6f 2c 20 77 6f 72 6c 64 00");
    CHECK_EQ(r.reg(RAX), 12ull);
}

// rep movsb of "emulated ok" onto the stack, then read the first 8 bytes back
TEST(rep_movsb) {
    Run r("48 8d 35 16 00 00 00 48 89 e7 48 83 ef 40 48 c7 c1 0b 00 00 00 f3 a4 48 8b 44 24 c0 f4 "
          "65 6d 75 6c 61 74 65 64 20 6f 6b");
    std::uint64_t expect;
    std::memcpy(&expect, "emulated", 8);
    CHECK_EQ(r.reg(RAX), expect);
    CHECK_EQ(r.reg(RCX), 0ull);
}

// rep stosq: 8 qwords of 0x41..., rdi advanced by 64
TEST(rep_stosq) {
    Run r("48 89 e7 48 81 ef 00 01 00 00 48 89 fb 48 b8 41 41 41 41 41 41 41 41 b9 08 00 00 00 f3 48 ab "
          "48 8b 43 38 48 89 fa 48 29 da f4");
    CHECK_EQ(r.reg(RAX), 0x4141414141414141ull);
    CHECK_EQ(r.reg(RDX), 64ull);
}

// xor eax,eax ; mov ecx,1000 ; l: add rax,rcx ; loop l
TEST(loop_instruction) {
    Run r("31 c0 b9 e8 03 00 00 48 01 c8 e2 fb f4");
    CHECK_EQ(r.reg(RAX), 500500ull);
}

// push imm / pop / pushfq
TEST(push_pop_and_flags_image) {
    Run r("48 b8 88 77 66 55 44 33 22 11 50 6a 7f 5b 59 9c 5a f4");
    CHECK_EQ(r.reg(RBX), 0x7full);
    CHECK_EQ(r.reg(RCX), 0x1122334455667788ull);
    CHECK((r.reg(RDX) & 2) != 0);   // reserved bit 1 always reads as 1
}

// pxor / movq / paddq / movq back to a GPR
TEST(sse_subset) {
    Run r("66 0f ef c0 48 b8 08 07 06 05 04 03 02 01 66 48 0f 6e c8 66 0f d4 c1 66 0f d4 c1 66 48 0f 7e c3 f4");
    CHECK_EQ(r.reg(RBX), 0x020406080a0c0e10ull);   // 2 * 0x0102030405060708
}

TEST(divide_by_zero_is_a_fault_with_precise_state) {
    Run r("b8 0a 00 00 00 31 c9 f7 f1 f4");   // mov eax,10 ; xor ecx,ecx ; div ecx
    CHECK(r.emu.stop_reason() == StopReason::Fault);
    CHECK(r.emu.stop_detail().find("divide error") != std::string::npos);
    CHECK_EQ(r.emu.cpu().rip, 0x400007ull);   // rip still points at the div
    CHECK_EQ(r.reg(RAX), 10ull);
}

TEST(write_to_read_only_code_faults) {
    Emulator emu;
    RawOptions o;
    o.perm = kRead | kExec;
    load_raw(emu, hex("48 8d 05 00 00 00 00 c6 00 90 f4"), o);   // lea rax,[rip] ; mov byte [rax],0x90
    emu.run();
    CHECK(emu.stop_reason() == StopReason::Fault);
    CHECK(emu.stop_detail().find("write to non-writable") != std::string::npos);
}

TEST(executing_the_stack_faults) {
    Run r("48 89 e0 ff e0");   // mov rax,rsp ; jmp rax
    CHECK(r.emu.stop_reason() == StopReason::Fault);
    CHECK(r.emu.stop_detail().find("execution of non-executable") != std::string::npos);
}

// lea rdi,[patch] ; mov byte [rdi],0xc3 ; call patch ; mov eax,42 ; hlt ; patch: int3
TEST(self_modifying_code_is_detected_and_executed_correctly) {
    Run r("48 8d 3d 0e 00 00 00 c6 07 c3 e8 06 00 00 00 b8 2a 00 00 00 f4 cc");
    CHECK(r.emu.stop_reason() == StopReason::Halt);   // the int3 was patched into a ret
    CHECK_EQ(r.reg(RAX), 42ull);
    CHECK_EQ(r.emu.layers().size(), 1u);
    if (!r.emu.layers().empty()) {
        CHECK_EQ(r.emu.layers()[0].first_exec, 0x400015ull);
        CHECK_EQ(r.emu.layers()[0].writer_rip, 0x400007ull);
        CHECK_EQ(r.emu.layers()[0].bytes.size(), 1u);
    }
}

// mmap(RWX) a page, write "mov eax,1234 ; ret" into it, call it
TEST(code_generated_into_mmap_memory) {
    Run r("31 ff be 00 10 00 00 ba 07 00 00 00 41 ba 22 00 00 00 49 c7 c0 ff ff ff ff 45 31 c9 b8 09 00 00 00 "
          "0f 05 48 89 c3 c7 03 48 8d 3a 2a c6 03 b8 c7 43 01 d2 04 00 00 c6 43 05 c3 ff d3 f4");
    CHECK(r.emu.stop_reason() == StopReason::Halt);
    CHECK_EQ(r.reg(RAX), 1234ull);
    CHECK_EQ(r.emu.layers().size(), 1u);
    CHECK(!r.emu.syscalls().empty() && r.emu.syscalls()[0].detail.find("RWX") != std::string::npos);
}

// socket ; connect(127.0.0.1:4444) ; dup2(fd, 0) ; execve("/bin/sh") ; exit(3)
// Nothing reaches the host: the sandbox records the intent and returns errors.
TEST(network_and_exec_are_recorded_not_performed) {
    Run r("b8 29 00 00 00 bf 02 00 00 00 be 01 00 00 00 31 d2 0f 05 48 89 c7 48 b8 02 00 11 5c 7f 00 00 01 50 "
          "48 89 e6 ba 10 00 00 00 b8 2a 00 00 00 0f 05 be 00 00 00 00 b8 21 00 00 00 0f 05 48 b8 2f 62 69 6e "
          "2f 73 68 00 50 48 89 e7 31 f6 31 d2 b8 3b 00 00 00 0f 05 b8 3c 00 00 00 bf 03 00 00 00 0f 05");
    CHECK(r.emu.stop_reason() == StopReason::Exit);
    CHECK_EQ(r.emu.exit_code(), 3);
    const auto& sc = r.emu.syscalls();
    CHECK_EQ(sc.size(), 5u);
    if (sc.size() == 5) {
        CHECK_EQ(sc[0].name, std::string("socket"));
        CHECK(sc[0].detail.find("AF_INET") != std::string::npos);
        CHECK_EQ(sc[1].name, std::string("connect"));
        CHECK(sc[1].detail.find("127.0.0.1:4444") != std::string::npos);
        CHECK_EQ(sc[1].result, -111ll);   // ECONNREFUSED
        CHECK(sc[2].detail.find("reverse-shell") != std::string::npos);
        CHECK_EQ(sc[3].name, std::string("execve"));
        CHECK(sc[3].detail.find("\"/bin/sh\"") != std::string::npos);
        CHECK_EQ(sc[3].tag, std::string("exec"));
    }
}

TEST(instruction_limit_stops_infinite_loops) {
    Options o;
    o.max_instructions = 10000;
    Run r("eb fe", o);
    CHECK(r.emu.stop_reason() == StopReason::InstructionLimit);
    CHECK_EQ(r.emu.instruction_count(), 10000ull);
}

TEST(memory_limit_is_enforced) {
    Memory m(1 << 20);
    bool threw = false;
    try {
        m.map(0x10000, 2 << 20, kRead);
    } catch (const Fault& f) {
        threw = f.kind == FaultKind::Limit;
    }
    CHECK(threw);
    CHECK_EQ(m.mapped_bytes(), 0u);
}

TEST(cross_page_access) {
    Memory m;
    m.map(0x1000, 0x2000, kRead | kWrite);
    const std::uint64_t v = 0x1122334455667788ull;
    m.write(0x1ffc, &v, 8);
    std::uint64_t back = 0;
    m.read(0x1ffc, &back, 8);
    CHECK_EQ(back, v);
    m.protect(0x2000, 0x1000, kRead);
    bool threw = false;
    try {
        m.write(0x1ffe, &v, 8);   // spans a writable and a read-only page: must change nothing
    } catch (const Fault&) {
        threw = true;
    }
    CHECK(threw);
    m.read(0x1ffc, &back, 8);
    CHECK_EQ(back, v);
}

TEST(undecodable_bytes_stop_cleanly) {
    Run r("06");   // push es: invalid in 64-bit mode
    CHECK(r.emu.stop_reason() == StopReason::InvalidInstruction);
}

// Hostile input: random byte strings as code. Every run must end in a clean stop reason,
// never a crash, a hang or a host-side memory error (the CI runs this under ASan/UBSan).
TEST(fuzz_random_programs) {
    std::uint64_t s = 0x9e3779b97f4a7c15ull;
    auto rnd = [&] { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; };
    int stopped = 0;
    for (int iter = 0; iter < 3000; ++iter) {
        std::vector<std::uint8_t> code(16 + rnd() % 240);
        for (auto& b : code) b = static_cast<std::uint8_t>(rnd());
        Options o;
        o.max_instructions = 20000;
        o.max_memory = 64 << 20;
        Emulator emu(o);
        load_raw(emu, code);
        emu.cpu().gpr[RAX] = rnd();
        emu.cpu().gpr[RBX] = rnd() % 0x10000 + 0x400000;   // some registers point into mapped memory
        emu.cpu().gpr[RSI] = 0x400000;
        emu.run();
        stopped += emu.stop_reason() != StopReason::Running;
    }
    CHECK_EQ(stopped, 3000);
}
