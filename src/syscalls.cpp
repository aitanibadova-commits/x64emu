// Linux x86-64 system calls, emulated. Nothing is forwarded to the host kernel: files cannot be
// opened, sockets are never created and processes are never spawned. Each call is recorded with
// decoded arguments so the analyst sees what the guest *tried* to do.
#include <algorithm>
#include <cstdio>
#include <cstring>

#include "x64emu/emulator.hpp"

namespace x64emu {
namespace {

constexpr std::int64_t kENOENT = 2, kEBADF = 9, kEAGAIN = 11, kENOMEM = 12, kEACCES = 13, kEFAULT = 14,
                       kEINVAL = 22, kENOSYS = 38, kEPERM = 1, kECONNREFUSED = 111, kENODEV = 19;

struct SysInfo {
    const char* name;
    const char* tag;
};

const SysInfo* sys_info(std::uint64_t nr) {
    static const std::pair<std::uint64_t, SysInfo> table[] = {
        {0, {"read", "io"}}, {1, {"write", "io"}}, {2, {"open", "file"}}, {3, {"close", "io"}},
        {4, {"stat", "file"}}, {5, {"fstat", "io"}}, {6, {"lstat", "file"}}, {8, {"lseek", "io"}},
        {9, {"mmap", "memory"}}, {10, {"mprotect", "memory"}}, {11, {"munmap", "memory"}}, {12, {"brk", "memory"}},
        {13, {"rt_sigaction", "signal"}}, {14, {"rt_sigprocmask", "signal"}}, {16, {"ioctl", "io"}},
        {17, {"pread64", "io"}}, {19, {"readv", "io"}}, {20, {"writev", "io"}}, {21, {"access", "file"}},
        {22, {"pipe", "io"}}, {24, {"sched_yield", ""}}, {28, {"madvise", "memory"}}, {32, {"dup", "io"}},
        {33, {"dup2", "io"}}, {35, {"nanosleep", "time"}}, {39, {"getpid", "process"}}, {41, {"socket", "network"}},
        {42, {"connect", "network"}}, {43, {"accept", "network"}}, {44, {"sendto", "network"}},
        {45, {"recvfrom", "network"}}, {49, {"bind", "network"}}, {50, {"listen", "network"}},
        {56, {"clone", "process"}}, {57, {"fork", "process"}}, {58, {"vfork", "process"}}, {59, {"execve", "exec"}},
        {60, {"exit", "process"}}, {61, {"wait4", "process"}}, {62, {"kill", "process"}}, {63, {"uname", "probe"}},
        {72, {"fcntl", "io"}}, {78, {"getdents", "file"}}, {79, {"getcwd", "file"}}, {80, {"chdir", "file"}},
        {82, {"rename", "file"}}, {83, {"mkdir", "file"}}, {84, {"rmdir", "file"}}, {85, {"creat", "file"}},
        {86, {"link", "file"}}, {87, {"unlink", "file"}}, {88, {"symlink", "file"}}, {89, {"readlink", "file"}},
        {90, {"chmod", "file"}}, {92, {"chown", "file"}}, {96, {"gettimeofday", "time"}}, {97, {"getrlimit", "process"}},
        {101, {"ptrace", "anti-debug"}}, {102, {"getuid", "probe"}}, {104, {"getgid", "probe"}}, {105, {"setuid", "privilege"}},
        {106, {"setgid", "privilege"}}, {107, {"geteuid", "probe"}}, {108, {"getegid", "probe"}}, {110, {"getppid", "process"}},
        {157, {"prctl", "process"}}, {158, {"arch_prctl", "process"}}, {186, {"gettid", "process"}},
        {201, {"time", "time"}}, {202, {"futex", ""}}, {217, {"getdents64", "file"}}, {218, {"set_tid_address", "process"}},
        {228, {"clock_gettime", "time"}}, {230, {"clock_nanosleep", "time"}}, {231, {"exit_group", "process"}},
        {257, {"openat", "file"}}, {262, {"newfstatat", "file"}}, {263, {"unlinkat", "file"}}, {273, {"set_robust_list", ""}},
        {288, {"accept4", "network"}}, {302, {"prlimit64", "process"}}, {318, {"getrandom", "probe"}},
        {319, {"memfd_create", "exec"}}, {322, {"execveat", "exec"}}, {334, {"rseq", ""}}, {435, {"clone3", "process"}},
    };
    for (const auto& [n, info] : table)
        if (n == nr) return &info;
    return nullptr;
}

std::string hex(std::uint64_t v) {
    char b[24];
    std::snprintf(b, sizeof b, "0x%llx", static_cast<unsigned long long>(v));
    return b;
}

std::string quote(const std::string& s, std::size_t max = 80) {
    std::string out = "\"";
    for (std::size_t i = 0; i < s.size() && i < max; ++i) {
        unsigned char ch = static_cast<unsigned char>(s[i]);
        if (ch == '\n') out += "\\n";
        else if (ch == '\t') out += "\\t";
        else if (ch == '"' || ch == '\\') { out += '\\'; out += static_cast<char>(ch); }
        else if (ch < 0x20 || ch > 0x7e) { char b[8]; std::snprintf(b, sizeof b, "\\x%02x", ch); out += b; }
        else out += static_cast<char>(ch);
    }
    if (s.size() > max) out += "...";
    return out + "\"";
}

std::string prot_str(std::uint64_t p) {
    std::string s;
    s += (p & 1) ? 'r' : '-';
    s += (p & 2) ? 'w' : '-';
    s += (p & 4) ? 'x' : '-';
    return s;
}

std::uint8_t to_perm(std::uint64_t prot) {
    return static_cast<std::uint8_t>(((prot & 1) ? kRead : 0) | ((prot & 2) ? kWrite : 0) | ((prot & 4) ? kExec : 0));
}

}  // namespace

void Emulator::do_syscall() {
    auto& g = cpu_.gpr;
    const std::uint64_t nr = g[RAX];
    const std::uint64_t a0 = g[RDI], a1 = g[RSI], a2 = g[RDX], a3 = g[R10], a4 = g[R8];
    SyscallEvent ev;
    ev.index = icount_;
    ev.rip = current_rip_;
    ev.number = nr;
    const SysInfo* info = sys_info(nr);
    ev.name = info ? info->name : "syscall_" + std::to_string(nr);
    ev.tag = info ? info->tag : "unknown";
    std::int64_t ret = -kENOSYS;
    std::string& d = ev.detail;

    auto cstr = [&](std::uint64_t p) { return p ? quote(mem_.read_cstring(p, 512)) : std::string("NULL"); };
    auto argv_str = [&](std::uint64_t p) {
        std::string s = "[";
        for (int i = 0; i < 16 && p; ++i) {
            std::uint64_t ptr = 0;
            try { mem_.peek(p + 8ull * i, &ptr, 8); } catch (const Fault&) { break; }
            if (!ptr) break;
            if (i) s += ", ";
            s += cstr(ptr);
        }
        return s + "]";
    };

    try {
        switch (nr) {
            case 0: {   // read
                d = "fd=" + std::to_string(a0) + ", count=" + std::to_string(a2);
                if (a0 != 0) { ret = -kEBADF; break; }
                const std::size_t n = std::min<std::size_t>(a2, opts_.stdin_data.size() - stdin_pos_);
                if (n) mem_.write(a1, opts_.stdin_data.data() + stdin_pos_, n);
                stdin_pos_ += n;
                ret = static_cast<std::int64_t>(n);
                break;
            }
            case 1: case 20: {   // write, writev
                std::string data;
                if (nr == 1) {
                    std::vector<char> buf(std::min<std::uint64_t>(a2, 1 << 20));
                    mem_.read(a1, buf.data(), buf.size());
                    data.assign(buf.begin(), buf.end());
                } else {
                    for (std::uint64_t i = 0; i < std::min<std::uint64_t>(a2, 64); ++i) {
                        std::uint64_t iov[2];
                        mem_.read(a1 + 16 * i, iov, 16);
                        std::vector<char> buf(std::min<std::uint64_t>(iov[1], 1 << 20));
                        mem_.read(iov[0], buf.data(), buf.size());
                        data.append(buf.begin(), buf.end());
                    }
                }
                d = "fd=" + std::to_string(a0) + ", " + quote(data, 60) + ", " + std::to_string(data.size()) + " bytes";
                if (a0 == 1 || a0 == 2) {
                    std::string& sink = a0 == 1 ? out_ : err_;
                    if (sink.size() < opts_.max_output) sink += data.substr(0, opts_.max_output - sink.size());
                    ret = static_cast<std::int64_t>(data.size());
                } else if (a0 >= 100) {
                    ev.tag = "network";
                    d += " (to emulated socket)";
                    ret = static_cast<std::int64_t>(data.size());
                } else {
                    ret = -kEBADF;
                }
                break;
            }
            case 2: case 85: case 257: case 4: case 6: case 21: case 87: case 263: case 82: case 83: case 84: case 90: case 92: case 86: case 88: case 89: {
                // file system: logged, never touched
                const std::uint64_t path = nr == 257 || nr == 263 ? a1 : a0;
                d = "path=" + cstr(path);
                if (nr == 2 || nr == 257) d += ", flags=" + hex(nr == 2 ? a1 : a2);
                ret = -kENOENT;
                break;
            }
            case 3: d = "fd=" + std::to_string(a0); ret = 0; break;
            case 5: case 262: ret = -kEBADF; d = "fd=" + std::to_string(a0); break;
            case 9: {   // mmap
                const std::uint64_t len = a1, prot = a2, flags = a3, fd = a4;
                d = "addr=" + hex(a0) + ", len=" + hex(len) + ", prot=" + prot_str(prot) + ", flags=" + hex(flags) + ", fd=" + std::to_string(static_cast<std::int64_t>(fd));
                if ((prot & 2) && (prot & 4)) d += "  [RWX mapping]";
                if (!(flags & 0x20)) { ret = -kENODEV; d += "  (file mappings are not emulated)"; break; }
                if (len == 0 || len > (256ull << 20)) { ret = -kEINVAL; break; }
                std::uint64_t at;
                if ((flags & 0x10) && a0) at = a0 & ~(Memory::kPageSize - 1);   // MAP_FIXED
                else {
                    at = mem_.find_free(len, a0 ? a0 : mmap_hint);
                    mmap_hint = at + ((len + Memory::kPageSize - 1) & ~(Memory::kPageSize - 1));
                }
                try {
                    mem_.map(at, len, to_perm(prot));
                    ret = static_cast<std::int64_t>(at);
                } catch (const Fault&) {
                    ret = -kENOMEM;
                }
                break;
            }
            case 10: {   // mprotect
                d = "addr=" + hex(a0) + ", len=" + hex(a1) + ", prot=" + prot_str(a2);
                const std::uint8_t old = mem_.perm_at(a0);
                if ((a2 & 4) && (old & kWrite)) d += "  [writable memory made executable]";
                if (!mem_.range_mapped(a0 & ~(Memory::kPageSize - 1), a1)) { ret = -kENOMEM; break; }
                mem_.protect(a0, a1, to_perm(a2));
                ret = 0;
                break;
            }
            case 11: d = "addr=" + hex(a0) + ", len=" + hex(a1); mem_.unmap(a0, a1); ret = 0; break;
            case 12: {   // brk
                d = "addr=" + hex(a0);
                if (a0 > brk_end && a0 < brk_start + (256ull << 20)) {
                    try {
                        mem_.map(brk_end, a0 - brk_end, kRead | kWrite);
                        brk_end = a0;
                    } catch (const Fault&) {
                    }
                }
                ret = static_cast<std::int64_t>(brk_end);
                break;
            }
            case 13: case 14: case 28: case 72: case 16: case 202: case 273: case 334: case 24: case 302: case 97:
                d = "a0=" + hex(a0) + ", a1=" + hex(a1);
                ret = (nr == 334 || nr == 16) ? -kENOSYS : 0;
                break;
            case 32: case 33: {
                d = nr == 33 ? "oldfd=" + std::to_string(a0) + ", newfd=" + std::to_string(a1) : "fd=" + std::to_string(a0);
                if (nr == 33 && a1 <= 2 && a0 >= 3) { ev.tag = "network"; d += "  [standard stream redirected to fd " + std::to_string(a0) + ": reverse-shell pattern]"; }
                ret = nr == 33 ? static_cast<std::int64_t>(a1) : next_fd_++;
                break;
            }
            case 35: case 230: d = "sleep requested, skipped"; ret = 0; break;
            case 39: ret = static_cast<std::int64_t>(pid); break;
            case 110: ret = 1; break;
            case 186: case 218: ret = static_cast<std::int64_t>(pid); break;
            case 102: case 104: case 107: case 108: ret = 1000; break;
            case 105: case 106: d = "id=" + std::to_string(a0); ret = -kEPERM; break;
            case 41: {   // socket
                static constexpr const char* kFam[] = {"AF_UNSPEC", "AF_UNIX", "AF_INET", "?", "?", "?", "?", "?", "?", "?", "AF_INET6"};
                d = std::string("domain=") + (a0 <= 10 ? kFam[a0] : std::to_string(a0).c_str()) + ", type=" + std::to_string(a1 & 0xf) + ", proto=" + std::to_string(a2);
                ret = 100 + (next_fd_++);   // a fake descriptor, so later connect() calls are visible
                break;
            }
            case 42: case 49: case 44: {   // connect, bind, sendto: decode the socket address
                const std::uint64_t sa = nr == 44 ? a4 : a1;
                d = "fd=" + std::to_string(a0);
                if (sa) {
                    std::uint8_t s[28] = {};
                    mem_.read(sa, s, std::min<std::uint64_t>(nr == 44 ? g[R9] : a2, sizeof s));
                    const unsigned fam = s[0] | (s[1] << 8);
                    const unsigned port = (s[2] << 8) | s[3];
                    char b[96];
                    if (fam == 2) std::snprintf(b, sizeof b, ", AF_INET %u.%u.%u.%u:%u", s[4], s[5], s[6], s[7], port);
                    else if (fam == 10) std::snprintf(b, sizeof b, ", AF_INET6 port %u", port);
                    else if (fam == 1) std::snprintf(b, sizeof b, ", AF_UNIX %s", quote(std::string(reinterpret_cast<char*>(s + 2), strnlen(reinterpret_cast<char*>(s + 2), 26))).c_str());
                    else std::snprintf(b, sizeof b, ", family %u", fam);
                    d += b;
                }
                ret = nr == 42 ? -kECONNREFUSED : nr == 49 ? 0 : static_cast<std::int64_t>(a2);
                break;
            }
            case 43: case 288: case 45: case 50: d = "fd=" + std::to_string(a0); ret = nr == 50 ? 0 : -kEAGAIN; break;
            case 56: case 57: case 58: case 435: d = "process creation refused"; ret = -kEAGAIN; break;
            case 59: case 322: {   // execve
                const std::uint64_t path = nr == 59 ? a0 : a1, argv = nr == 59 ? a1 : a2;
                d = "path=" + cstr(path) + ", argv=" + argv_str(argv);
                ret = -kEACCES;
                break;
            }
            case 319: d = "name=" + cstr(a0) + "  [anonymous executable file]"; ret = -kENOSYS; break;
            case 60: case 231: {
                d = "status=" + std::to_string(static_cast<int>(a0));
                exit_code_ = static_cast<int>(a0 & 0xff);
                ret = 0;
                stop(StopReason::Exit, "status " + std::to_string(exit_code_));
                break;
            }
            case 61: ret = -10; break;   // ECHILD
            case 62: d = "pid=" + std::to_string(static_cast<std::int64_t>(a0)) + ", sig=" + std::to_string(a1); ret = -kEPERM; break;
            case 63: {   // uname
                char u[390] = {};
                std::strcpy(u, "Linux");
                std::strcpy(u + 65, "sandbox");
                std::strcpy(u + 130, "6.1.0");
                std::strcpy(u + 195, "#1 SMP");
                std::strcpy(u + 260, "x86_64");
                mem_.write(a0, u, sizeof u);
                ret = 0;
                break;
            }
            case 79: { const char cwd[] = "/sandbox"; mem_.write(a0, cwd, sizeof cwd); ret = sizeof cwd; break; }
            case 96: case 228: {   // deterministic time
                const std::uint64_t secs = 1700000000 + icount_ / 1000000000;
                const std::uint64_t ts[2] = {secs, (icount_ % 1000000000)};
                mem_.write(nr == 96 ? a0 : a1, ts, 16);
                ret = 0;
                break;
            }
            case 201: ret = 1700000000; if (a0) { std::uint64_t t = 1700000000; mem_.write(a0, &t, 8); } break;
            case 101: {
                d = "request=" + std::to_string(a0);
                if (a0 == 0) d += " (PTRACE_TRACEME: debugger detection)";
                ret = 0;   // report "not being debugged"
                break;
            }
            case 157: d = "option=" + std::to_string(a0); ret = 0; break;
            case 158: {   // arch_prctl
                if (a0 == 0x1002) { cpu_.fs_base = a1; d = "ARCH_SET_FS " + hex(a1); ret = 0; }
                else if (a0 == 0x1001) { cpu_.gs_base = a1; d = "ARCH_SET_GS " + hex(a1); ret = 0; }
                else if (a0 == 0x1003) { mem_.write(a1, &cpu_.fs_base, 8); ret = 0; }
                else ret = -kEINVAL;
                break;
            }
            case 318: {   // getrandom: deterministic bytes
                const std::size_t n = std::min<std::uint64_t>(a1, 4096);
                std::vector<std::uint8_t> b(n);
                for (auto& x : b) {
                    rng_ ^= rng_ << 13; rng_ ^= rng_ >> 7; rng_ ^= rng_ << 17;
                    x = static_cast<std::uint8_t>(rng_);
                }
                mem_.write(a0, b.data(), n);
                d = std::to_string(n) + " bytes (deterministic)";
                ret = static_cast<std::int64_t>(n);
                break;
            }
            default:
                d = "a0=" + hex(a0) + ", a1=" + hex(a1) + ", a2=" + hex(a2) + "  (not emulated)";
                ret = -kENOSYS;
                break;
        }
    } catch (const Fault& f) {
        d += std::string("  (bad pointer: ") + f.what() + ")";
        ret = -kEFAULT;
    }
    ev.result = ret;
    g[RAX] = static_cast<std::uint64_t>(ret);
    g[RCX] = cpu_.rip;                       // syscall clobbers rcx and r11
    g[R11] = cpu_.rflags;
    if (syscalls_.size() < 100000) syscalls_.push_back(std::move(ev));
}

}  // namespace x64emu
