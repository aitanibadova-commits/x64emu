// Emulated Windows x64 user-mode environment: PE loading, TEB/PEB/loader structures, fake system
// DLLs with export tables, and host-side handlers for the APIs. See windows.hpp.
#include "x64emu/windows.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>

#include "x64emu/loader.hpp"

namespace x64emu {
namespace {

constexpr std::uint64_t kTeb = 0x7ff6f0000000ull;
constexpr std::uint64_t kPeb = kTeb + 0x1000;
constexpr std::uint64_t kLdr = kTeb + 0x2000;        // PEB_LDR_DATA + LDR entries
constexpr std::uint64_t kStrings = kTeb + 0x8000;    // UNICODE_STRING buffers, command line...
constexpr std::uint64_t kEnvSize = 0x40000;
constexpr std::uint64_t kDllArea = 0x7ffd00000000ull;
constexpr std::uint64_t kDllSpan = 0x100000;
constexpr std::uint64_t kHeapBase = 0x10000000ull;
constexpr std::uint64_t kStackTop = 0x7ffffff00000ull;
constexpr std::uint64_t kStackSize = 1u << 20;
constexpr std::uint64_t kShared = 0x7ffe0000ull;     // KUSER_SHARED_DATA
constexpr std::uint64_t kStubsOffset = 0x20000;       // inside each fake DLL
constexpr std::uint64_t kDataOffset = 0x80000;        // data exports (_fmode, _iob...)

std::string lower(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string hex(std::uint64_t v) {
    char b[24];
    std::snprintf(b, sizeof b, "0x%llx", static_cast<unsigned long long>(v));
    return b;
}

std::string quote(const std::string& s, std::size_t max = 200) {
    std::string o = "\"";
    for (std::size_t i = 0; i < s.size() && i < max; ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == '\n') o += "\\n";
        else if (c == '\r') o += "\\r";
        else if (c < 0x20 || c > 0x7e) { char b[8]; std::snprintf(b, sizeof b, "\\x%02x", c); o += b; }
        else o += static_cast<char>(c);
    }
    if (s.size() > max) o += "...";
    return o + "\"";
}

}  // namespace

bool is_pe(const std::vector<std::uint8_t>& f) {
    if (f.size() < 0x40 || f[0] != 'M' || f[1] != 'Z') return false;
    const std::uint32_t pe = f[0x3c] | (f[0x3d] << 8) | (f[0x3e] << 16) | (std::uint32_t(f[0x3f]) << 24);
    return pe + 4 <= f.size() && f[pe] == 'P' && f[pe + 1] == 'E' && f[pe + 2] == 0 && f[pe + 3] == 0;
}

namespace {

class WinEnv;

// Arguments and helpers for one API call (Win64 calling convention).
struct Call {
    WinEnv& env;
    Emulator& e;
    bool wide = false;          // the ...W variant
    std::string detail;
    bool redirected = false;    // the handler set rip itself (guest callbacks)
    bool suppress = false;      // do not record this call

    std::uint64_t arg(int i) const {
        const auto& g = e.cpu().gpr;
        switch (i) {
            case 0: return g[RCX];
            case 1: return g[RDX];
            case 2: return g[R8];
            case 3: return g[R9];
            default: {
                std::uint64_t v = 0;
                e.memory().read(g[RSP] + 8ull * (i + 1), &v, 8);
                return v;
            }
        }
    }
    std::string astr(std::uint64_t p, std::size_t max = 4096) const { return p ? e.memory().read_cstring(p, max) : std::string(); }
    std::string wstr(std::uint64_t p, std::size_t max = 4096) const {
        std::string s;
        for (std::size_t i = 0; p && i < max; ++i) {
            std::uint16_t ch = 0;
            try { e.memory().peek(p + 2 * i, &ch, 2); } catch (const Fault&) { break; }
            if (!ch) break;
            s.push_back(ch < 0x80 ? static_cast<char>(ch) : '?');
        }
        return s;
    }
    std::string str(std::uint64_t p) const { return wide ? wstr(p) : astr(p); }
    std::string sarg(int i) const { return str(arg(i)); }
    void put64(std::uint64_t p, std::uint64_t v) { if (p) e.memory().write(p, &v, 8); }
    void put32(std::uint64_t p, std::uint32_t v) { if (p) e.memory().write(p, &v, 4); }
    std::uint64_t get64(std::uint64_t p) const { std::uint64_t v = 0; e.memory().read(p, &v, 8); return v; }
    std::uint32_t get32(std::uint64_t p) const { std::uint32_t v = 0; e.memory().read(p, &v, 4); return v; }
    // writes a string as ANSI or UTF-16 (with terminator); returns characters written
    std::size_t put_str(std::uint64_t p, const std::string& s, std::size_t cap, bool as_wide) {
        if (!p || cap == 0) return 0;
        const std::size_t n = std::min(s.size(), cap - 1);
        if (as_wide) {
            std::vector<std::uint16_t> w(n + 1, 0);
            for (std::size_t i = 0; i < n; ++i) w[i] = static_cast<unsigned char>(s[i]);
            e.memory().write(p, w.data(), w.size() * 2);
        } else {
            e.memory().write(p, s.data(), n);
            const char z = 0;
            e.memory().write(p + n, &z, 1);
        }
        return n;
    }
};

using Handler = std::uint64_t (*)(Call&);

struct Api {
    const char* dll;
    const char* name;
    const char* tag;   // event category; nullptr = not recorded (CRT / heap / sync internals)
    Handler fn;
};

struct Module {
    std::string name;   // lower case, "kernel32.dll"
    std::string display;
    std::uint64_t base = 0, size = 0;
    std::map<std::string, std::uint64_t> stubs;     // export name -> address
    std::uint64_t next_stub = 0, next_data = 0;
    bool image = false;  // the main executable
};

struct Stub {
    std::string module, name;
    const Api* api = nullptr;
    bool wide = false;
};

struct Chain {   // guest functions called one after another from host code
    std::vector<std::uint64_t> fns;
    std::size_t next = 0;
    std::uint64_t rcx = 0, rdx = 0, r8 = 0;
    std::uint64_t final_ret = 0;
    std::uint64_t final_rax = 0;
};

const std::vector<Api>& api_table();

class WinEnv {
public:
    explicit WinEnv(Emulator& emu) : e(emu) {}
    Emulator& e;
    std::vector<Module> modules;
    std::map<std::uint64_t, Stub> stubs;
    std::uint64_t heap_next = kHeapBase, heap_mapped = kHeapBase;
    std::map<std::uint64_t, std::uint64_t> allocs;   // heap block -> size
    std::uint64_t next_handle = 0x1000;
    std::map<std::uint64_t, std::string> handles;    // handle -> description (file path, key...)
    std::map<std::uint32_t, std::uint64_t> tls;
    std::uint32_t next_tls = 1;
    std::string command_line = "sample.exe", image_path = "C:\\Users\\user\\Desktop\\sample.exe";
    std::uint64_t cmdline_a = 0, cmdline_w = 0;
    std::uint64_t chain_stub = 0, exit_stub = 0;
    std::vector<Chain> chains;
    std::uint64_t rng = 0x2545f4914f6cdd1dull;
    std::set<std::string> logged_once;

    // ------------------------------------------------------------------- memory helpers
    std::uint64_t heap_alloc(std::uint64_t size, bool zero = true) {
        size = (std::max<std::uint64_t>(size, 1) + 15) & ~15ull;
        if (size > (256ull << 20)) return 0;
        const std::uint64_t p = heap_next;
        while (heap_next + size > heap_mapped) {
            e.memory().map(heap_mapped, 1u << 20, kRead | kWrite);
            heap_mapped += 1u << 20;
        }
        heap_next += size + 16;
        allocs[p] = size;
        if (zero) {
            std::vector<std::uint8_t> z(size, 0);
            e.memory().poke(p, z.data(), z.size());
        }
        return p;
    }
    std::uint64_t alloc_string(const std::string& s, bool wide) {
        const std::uint64_t p = heap_alloc((s.size() + 1) * (wide ? 2 : 1));
        if (wide) {
            std::vector<std::uint16_t> w(s.size() + 1, 0);
            for (std::size_t i = 0; i < s.size(); ++i) w[i] = static_cast<unsigned char>(s[i]);
            e.memory().poke(p, w.data(), w.size() * 2);
        } else {
            e.memory().poke(p, s.c_str(), s.size() + 1);
        }
        return p;
    }
    std::uint64_t new_handle(const std::string& what) {
        const std::uint64_t h = next_handle;
        next_handle += 4;
        handles[h] = what;
        return h;
    }

    // ------------------------------------------------------------------- modules and stubs
    Module* find_module(const std::string& name) {
        std::string n = lower(name);
        if (auto slash = n.find_last_of("\\/"); slash != std::string::npos) n = n.substr(slash + 1);
        if (n.find('.') == std::string::npos) n += ".dll";
        for (auto& m : modules)
            if (m.name == n) return &m;
        return nullptr;
    }

    Module& module(const std::string& name) {
        if (Module* m = find_module(name)) return *m;
        std::string n = lower(name);
        if (auto slash = n.find_last_of("\\/"); slash != std::string::npos) n = n.substr(slash + 1);
        if (n.find('.') == std::string::npos) n += ".dll";
        // API sets (api-ms-win-crt-*, api-ms-win-core-*) forward to ucrtbase / kernelbase
        Module m;
        m.name = n;
        m.display = n;
        std::size_t dlls = 0;
        for (const auto& x : modules) dlls += !x.image;
        m.base = kDllArea + kDllSpan * dlls;
        m.size = kDllSpan;
        m.next_stub = m.base + kStubsOffset;
        m.next_data = m.base + kDataOffset;
        e.memory().map(m.base, kDllSpan, kRead | kExec);
        e.memory().protect(m.base + kDataOffset, kDllSpan - kDataOffset, kRead | kWrite);
        modules.push_back(std::move(m));
        Module& ref = modules.back();
        build_dll_image(ref);
        rebuild_ldr();
        return ref;
    }

    // A minimal PE image: DOS + NT headers and a sorted export table over every API this
    // environment knows for the DLL, so shellcode that parses exports finds real stubs.
    void build_dll_image(Module& m) {
        std::vector<std::string> names;
        const std::string short_name = m.name.substr(0, m.name.find('.'));
        for (const auto& a : api_table())
            if (lower(a.dll) == short_name) {
                names.push_back(a.name);
                const std::string n = a.name;
                if (short_name != "msvcrt" && n.size() > 1 && n.back() == 'A' && std::islower(static_cast<unsigned char>(n[n.size() - 2])))
                    names.push_back(n.substr(0, n.size() - 1) + "W");
            }
        std::sort(names.begin(), names.end());
        names.erase(std::unique(names.begin(), names.end()), names.end());
        for (const auto& n : names) stub(m, n);

        std::vector<std::uint8_t> img(0x20000, 0);
        auto w16 = [&](std::size_t o, std::uint16_t v) { std::memcpy(&img[o], &v, 2); };
        auto w32 = [&](std::size_t o, std::uint32_t v) { std::memcpy(&img[o], &v, 4); };
        auto w64 = [&](std::size_t o, std::uint64_t v) { std::memcpy(&img[o], &v, 8); };
        img[0] = 'M';
        img[1] = 'Z';
        w32(0x3c, 0x80);
        std::memcpy(&img[0x80], "PE\0\0", 4);
        w16(0x84, 0x8664);
        w16(0x86, 1);
        w16(0x94, 0xf0);
        w16(0x96, 0x2022);   // executable image, DLL, large address aware
        const std::size_t opt = 0x98;
        w16(opt, 0x20b);
        w64(opt + 24, m.base);
        w32(opt + 32, 0x1000);
        w32(opt + 36, 0x200);
        w32(opt + 56, static_cast<std::uint32_t>(m.size));
        w32(opt + 60, 0x400);
        w32(opt + 108, 16);
        // export directory at 0x1000
        const std::size_t ed = 0x1000, funcs = ed + 40, nameptrs = funcs + 4 * names.size(), ords = nameptrs + 4 * names.size();
        std::size_t strings = ords + 2 * names.size();
        const std::size_t dllname = strings;
        std::memcpy(&img[dllname], m.display.c_str(), m.display.size() + 1);
        strings += m.display.size() + 1;
        w32(ed + 12, static_cast<std::uint32_t>(dllname));
        w32(ed + 16, 1);
        w32(ed + 20, static_cast<std::uint32_t>(names.size()));
        w32(ed + 24, static_cast<std::uint32_t>(names.size()));
        w32(ed + 28, static_cast<std::uint32_t>(funcs));
        w32(ed + 32, static_cast<std::uint32_t>(nameptrs));
        w32(ed + 36, static_cast<std::uint32_t>(ords));
        for (std::size_t i = 0; i < names.size() && strings + names[i].size() + 1 < img.size(); ++i) {
            w32(funcs + 4 * i, static_cast<std::uint32_t>(m.stubs[names[i]] - m.base));
            w32(nameptrs + 4 * i, static_cast<std::uint32_t>(strings));
            w16(ords + 2 * i, static_cast<std::uint16_t>(i));
            std::memcpy(&img[strings], names[i].c_str(), names[i].size() + 1);
            strings += names[i].size() + 1;
        }
        w32(opt + 112, static_cast<std::uint32_t>(ed));
        w32(opt + 116, static_cast<std::uint32_t>(strings - ed));
        e.memory().poke(m.base, img.data(), kStubsOffset);
    }

    std::uint64_t stub(Module& m, const std::string& name) {
        if (auto it = m.stubs.find(name); it != m.stubs.end()) return it->second;
        // data exports: the IAT slot must point at a variable
        static const std::map<std::string, std::uint64_t> data_exports = {
            {"_fmode", 0}, {"_commode", 0}, {"__initenv", 0}, {"_environ", 0}, {"__argc", 1}, {"__argv", 0}, {"_acmdln", 0},
            {"__mb_cur_max", 1}, {"_iob", 0}, {"_wcmdln", 0}, {"__winitenv", 0}};
        if (auto d = data_exports.find(name); d != data_exports.end()) {
            const std::uint64_t addr = m.next_data;
            m.next_data += name == "_iob" ? 0x100 : 16;
            std::uint64_t v = d->second;
            if (name == "_acmdln") v = cmdline_a;
            if (name == "_wcmdln") v = cmdline_w;
            e.memory().poke(addr, &v, 8);
            m.stubs[name] = addr;
            return addr;
        }
        const std::uint64_t addr = m.next_stub;
        m.next_stub += 16;
        static constexpr std::uint8_t body[16] = {0x31, 0xc0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc};
        e.memory().poke(addr, body, sizeof body);   // never executed: the hook runs instead
        m.stubs[name] = addr;
        Stub s{m.display, name, nullptr, false};
        const std::string short_name = m.name.substr(0, m.name.find('.'));
        // the DLL's own entry first, then the same function exported elsewhere (kernelbase,
        // api-ms-win-* API sets, ucrtbase, ntdll's C runtime copies)
        auto lookup = [&](const std::string& n, bool same_dll) -> const Api* {
            for (const auto& a : api_table())
                if (n == a.name && (!same_dll || lower(a.dll) == short_name)) return &a;
            return nullptr;
        };
        s.api = lookup(name, true);
        if (!s.api) s.api = lookup(name, false);
        if (!s.api && name.size() > 1 && name.back() == 'W') {   // A/W pairs share a handler
            const std::string ansi = name.substr(0, name.size() - 1) + "A";
            s.api = lookup(ansi, true);
            if (!s.api) s.api = lookup(ansi, false);
            s.wide = s.api != nullptr;
        }
        stubs[addr] = s;
        e.add_hook(addr, [this](Emulator&) { dispatch(); });
        return addr;
    }

    // ------------------------------------------------------------------- PEB loader lists
    void rebuild_ldr() {
        // PEB_LDR_DATA at kLdr; entries at kLdr + 0x100 * (i + 1); names in a string area
        std::uint64_t strings = kStrings + 0x4000;
        const std::size_t n = modules.size();
        auto entry = [&](std::size_t i) { return kLdr + 0x100 * (i + 1); };
        auto put = [&](std::uint64_t a, std::uint64_t v) { e.memory().poke(a, &v, 8); };
        auto put32 = [&](std::uint64_t a, std::uint32_t v) { e.memory().poke(a, &v, 4); };
        auto ustr = [&](std::uint64_t at, const std::string& s) {
            std::vector<std::uint16_t> w(s.begin(), s.end());
            w.push_back(0);
            e.memory().poke(strings, w.data(), w.size() * 2);
            const std::uint16_t len = static_cast<std::uint16_t>(2 * s.size()), max = static_cast<std::uint16_t>(len + 2);
            e.memory().poke(at, &len, 2);
            e.memory().poke(at + 2, &max, 2);
            put(at + 8, strings);
            strings += (w.size() * 2 + 15) & ~15ull;
        };
        put32(kLdr, 0x58);
        put32(kLdr + 4, 1);
        // three circular lists through the head: load order, memory order, initialization order
        for (int list = 0; list < 3; ++list) {
            const std::uint64_t head = kLdr + 0x10 + 0x10 * list;
            std::vector<std::uint64_t> nodes;
            for (std::size_t i = 0; i < n; ++i)
                if (!(list == 2 && modules[i].image)) nodes.push_back(entry(i) + 0x10 * list);
            if (nodes.empty()) {
                put(head, head);
                put(head + 8, head);
                continue;
            }
            put(head, nodes.front());
            put(head + 8, nodes.back());
            for (std::size_t k = 0; k < nodes.size(); ++k) {
                put(nodes[k], k + 1 < nodes.size() ? nodes[k + 1] : head);
                put(nodes[k] + 8, k ? nodes[k - 1] : head);
            }
        }
        for (std::size_t i = 0; i < n; ++i) {
            const Module& m = modules[i];
            put(entry(i) + 0x30, m.base);
            put(entry(i) + 0x38, 0);
            put32(entry(i) + 0x40, static_cast<std::uint32_t>(m.size));
            const std::string full = m.image ? image_path : "C:\\Windows\\System32\\" + m.display;
            ustr(entry(i) + 0x48, full);
            ustr(entry(i) + 0x58, m.image ? image_path.substr(image_path.find_last_of('\\') + 1) : m.display);
        }
    }

    void build_process(std::uint64_t image_base, std::uint64_t image_size) {
        Memory& mem = e.memory();
        mem.map(kTeb, kEnvSize, kRead | kWrite);
        mem.map(kShared, 0x1000, kRead);
        mem.map(kStackTop - kStackSize, kStackSize, kRead | kWrite);
        auto put = [&](std::uint64_t a, std::uint64_t v) { mem.poke(a, &v, 8); };
        auto put32 = [&](std::uint64_t a, std::uint32_t v) { mem.poke(a, &v, 4); };
        // TEB
        put(kTeb + 0x08, kStackTop);
        put(kTeb + 0x10, kStackTop - kStackSize);
        put(kTeb + 0x30, kTeb);
        put(kTeb + 0x40, e.pid);
        put(kTeb + 0x48, 1234);
        put(kTeb + 0x60, kPeb);
        // PEB: BeingDebugged = 0, NtGlobalFlag = 0, Windows 10 22H2
        put(kPeb + 0x10, image_base);
        put(kPeb + 0x18, kLdr);
        put32(kPeb + 0x118, 10);
        put32(kPeb + 0x11c, 0);
        put32(kPeb + 0x120, 19045);
        // KUSER_SHARED_DATA: tick count multiplier, version
        put32(kShared + 0x4, 0x0fa00000);
        put32(kShared + 0x26c, 10);
        // process parameters with the image path and command line
        const std::uint64_t params = kTeb + 0x6000;
        put(kPeb + 0x20, params);
        auto ustr = [&](std::uint64_t at, std::uint64_t buf, const std::string& s) {
            std::vector<std::uint16_t> w(s.begin(), s.end());
            w.push_back(0);
            mem.poke(buf, w.data(), w.size() * 2);
            const std::uint16_t len = static_cast<std::uint16_t>(2 * s.size()), max = static_cast<std::uint16_t>(len + 2);
            mem.poke(at, &len, 2);
            mem.poke(at + 2, &max, 2);
            put(at + 8, buf);
        };
        ustr(params + 0x60, kStrings, image_path);
        ustr(params + 0x70, kStrings + 0x1000, command_line);
        cmdline_w = kStrings + 0x1000;
        cmdline_a = kStrings + 0x3000;
        mem.poke(cmdline_a, command_line.c_str(), command_line.size() + 1);
        e.cpu().gs_base = kTeb;

        Module exe;
        exe.name = lower(image_path.substr(image_path.find_last_of('\\') + 1));
        exe.display = exe.name;
        exe.base = image_base;
        exe.size = image_size;
        exe.image = true;
        modules.push_back(exe);
        for (const char* dll : {"ntdll.dll", "kernel32.dll", "kernelbase.dll"}) module(dll);

        // a private module for the emulator's own return trampolines (not in the loader lists)
        const std::uint64_t own = kDllArea + 0x0ff00000;
        mem.map(own, 0x1000, kRead | kExec);
        mem.map(own + 0x1000, 0x1000, kRead | kWrite);   // stdio FILE objects, errno, lconv
        chain_stub = own;
        exit_stub = own + 16;
        e.add_hook(chain_stub, [this](Emulator&) { chain_return(); });
        e.add_hook(exit_stub, [this](Emulator&) {
            const int code = static_cast<int>(e.cpu().gpr[RAX]);
            record_event("kernel32!ExitProcess", "status=" + std::to_string(code) + " (entry point returned)", 0, "process");
            e.finish(StopReason::Exit, "status " + std::to_string(code), code & 0xff);
        });
    }

    // ------------------------------------------------------------------- guest callbacks
    void call_next() {
        Chain& c = chains.back();
        auto& cpu = e.cpu();
        while (c.next < c.fns.size() && c.fns[c.next] == 0) ++c.next;
        if (c.next < c.fns.size()) {
            const std::uint64_t fn = c.fns[c.next++];
            cpu.gpr[RSP] -= 0x20;   // shadow space for the callee
            cpu.gpr[RSP] -= 8;
            e.memory().write(cpu.gpr[RSP], &chain_stub, 8);
            cpu.gpr[RCX] = c.rcx;
            cpu.gpr[RDX] = c.rdx;
            cpu.gpr[R8] = c.r8;
            cpu.rip = fn;
            return;
        }
        const std::uint64_t ret = c.final_ret, rax = c.final_rax;
        chains.pop_back();
        if (ret != exit_stub) cpu.gpr[RAX] = rax;   // the entry point's return value is the exit status
        cpu.rip = ret;
    }
    void chain_return() {
        if (chains.empty()) {
            e.finish(StopReason::Fault, "return to an empty callback chain");
            return;
        }
        e.cpu().gpr[RSP] += 0x20;
        call_next();
    }
    // Called from a hook: pops the API's return address and runs `fns` before returning there.
    void run_callbacks(Call& c, std::vector<std::uint64_t> fns, std::uint64_t a0, std::uint64_t a1, std::uint64_t a2, std::uint64_t rax) {
        auto& cpu = e.cpu();
        std::uint64_t ret = 0;
        e.memory().read(cpu.gpr[RSP], &ret, 8);
        cpu.gpr[RSP] += 8;
        chains.push_back({std::move(fns), 0, a0, a1, a2, ret, rax});
        c.redirected = true;
        call_next();
    }

    // ------------------------------------------------------------------- dispatch
    void record_event(const std::string& name, const std::string& detail, std::int64_t result, const char* tag) {
        SyscallEvent ev;
        ev.index = e.instruction_count();
        std::uint64_t ret = 0;
        try { e.memory().peek(e.cpu().gpr[RSP], &ret, 8); } catch (const Fault&) {}
        ev.rip = ret;
        ev.name = name;
        ev.detail = detail;
        ev.result = result;
        ev.tag = tag ? tag : "";
        e.record(std::move(ev));
    }

    void dispatch() {
        auto& cpu = e.cpu();
        const auto it = stubs.find(e.current_rip());
        if (it == stubs.end()) return;
        const Stub& s = it->second;
        Call c{*this, e, s.wide, {}, false, false};
        std::uint64_t rv = 0;
        const char* tag = "unknown";
        if (s.api) {
            tag = s.api->tag;
            try {
                rv = s.api->fn(c);
            } catch (const Fault& f) {
                c.detail += std::string(c.detail.empty() ? "" : " ") + "(bad pointer: " + f.what() + ")";
                rv = 0;
            }
        } else {
            c.detail = "not emulated, returned 0; rcx=" + hex(c.arg(0)) + " rdx=" + hex(c.arg(1));
        }
        if (tag && !c.suppress) record_event(s.module.substr(0, s.module.find('.')) + "!" + s.name, c.detail, static_cast<std::int64_t>(rv), tag);
        if (e.stop_reason() != StopReason::Running || c.redirected) return;
        std::uint64_t ret = 0;
        e.memory().read(cpu.gpr[RSP], &ret, 8);
        cpu.gpr[RSP] += 8;
        cpu.gpr[RAX] = rv;
        cpu.rip = ret;
    }

    std::uint64_t rand() {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        return rng;
    }
};

WinEnv& env_of(Call& c) { return c.env; }

// ---------------------------------------------------------------------------- printf family
// Formats with guest arguments. Each conversion is rebuilt from validated characters and
// formatted on the host one at a time; guest format strings never reach host printf.
template <typename NextArg>
std::string guest_format(Call& c, const std::string& fmt, NextArg next, bool wide_default) {
    std::string out;
    for (std::size_t i = 0; i < fmt.size(); ++i) {
        if (fmt[i] != '%') { out.push_back(fmt[i]); continue; }
        std::size_t j = i + 1;
        std::string spec = "%";
        while (j < fmt.size() && std::string_view("-+ #0").find(fmt[j]) != std::string_view::npos) spec += fmt[j++];
        while (j < fmt.size() && (std::isdigit(static_cast<unsigned char>(fmt[j])) || fmt[j] == '.')) spec += fmt[j++];
        if (j < fmt.size() && fmt[j] == '*') { spec += std::to_string(static_cast<int>(next())); ++j; }
        std::string len;
        while (j < fmt.size() && std::string_view("hlLqjztI").find(fmt[j]) != std::string_view::npos) {
            if (fmt[j] == 'I') {   // I64 / I32
                if (fmt.compare(j, 3, "I64") == 0) { len = "ll"; j += 3; continue; }
                if (fmt.compare(j, 3, "I32") == 0) { j += 3; continue; }
            }
            len += fmt[j++];
        }
        if (j >= fmt.size()) break;
        const char conv = fmt[j];
        i = j;
        char buf[512];
        switch (conv) {
            case '%': out.push_back('%'); break;
            case 'd': case 'i': {
                const std::uint64_t v = next();
                const long long x = (len.find('l') != std::string::npos && len != "l") || len == "z" || len == "j" ? static_cast<long long>(v) : static_cast<long long>(static_cast<std::int32_t>(v));
                std::snprintf(buf, sizeof buf, (spec + "lld").c_str(), x);
                out += buf;
                break;
            }
            case 'u': case 'x': case 'X': case 'o': {
                const std::uint64_t v = next();
                const unsigned long long x = (len.find("ll") != std::string::npos || len == "z" || len == "j") ? v : static_cast<std::uint32_t>(v);
                std::snprintf(buf, sizeof buf, (spec + "ll" + conv).c_str(), x);
                out += buf;
                break;
            }
            case 'p': std::snprintf(buf, sizeof buf, "%016llX", static_cast<unsigned long long>(next())); out += buf; break;
            case 'c': out.push_back(static_cast<char>(next())); break;
            case 'f': case 'F': case 'e': case 'E': case 'g': case 'G': {
                const std::uint64_t bits = next();
                double d;
                std::memcpy(&d, &bits, 8);
                std::snprintf(buf, sizeof buf, (spec + conv).c_str(), d);
                out += buf;
                break;
            }
            case 's': case 'S': {
                const bool w = (conv == 'S') != (len == "l" || len == "w" ? true : wide_default) ? (conv == 'S' || len == "l" || len == "w" || wide_default) : false;
                const std::uint64_t p = next();
                const bool wide_arg = conv == 'S' ? !wide_default : (len == "l" || len == "w" || (wide_default && len != "h"));
                (void)w;
                std::string s = p ? (wide_arg ? c.wstr(p) : c.astr(p)) : "(null)";
                std::snprintf(buf, sizeof buf, (spec + "s").c_str(), s.substr(0, 400).c_str());
                out += buf;
                break;
            }
            case 'n':
                next();
                out += "[%n ignored]";
                c.detail += " format string contains %n";
                break;
            default: out.push_back(conv); break;
        }
        if (out.size() > (1u << 20)) break;
    }
    return out;
}

std::string format_varargs(Call& c, int fmt_index, bool wide) {
    const std::string fmt = wide ? c.wstr(c.arg(fmt_index)) : c.astr(c.arg(fmt_index));
    int k = fmt_index + 1;
    return guest_format(c, fmt, [&] { return c.arg(k++); }, wide);
}

std::string format_valist(Call& c, std::uint64_t fmt_ptr, std::uint64_t va, bool wide) {
    const std::string fmt = wide ? c.wstr(fmt_ptr) : c.astr(fmt_ptr);
    return guest_format(c, fmt, [&] { const std::uint64_t v = c.get64(va); va += 8; return v; }, wide);
}

// FILE* values handed out by __iob_func / __acrt_iob_func: stdin, stdout, stderr
constexpr std::uint64_t kIob = kDllArea + 0x0ff01000;   // writable page after the trampolines
int stream_of(std::uint64_t f) {
    if (f == kIob) return 0;
    if (f == kIob + 0x30) return 1;
    if (f == kIob + 0x60) return 2;
    return -1;
}
void out_stream(Call& c, std::uint64_t file, const std::string& s) {
    const int st = stream_of(file);
    if (st == 1 || st == 2) c.e.write_output(s, st == 2);
}

std::string root_key(std::uint64_t h, const WinEnv& env) {
    if ((h >> 31) == 0x1ffffffffull) h &= 0xffffffffull;   // predefined keys are sign-extended 32-bit values
    switch (h) {
        case 0x80000000: return "HKEY_CLASSES_ROOT";
        case 0x80000001: return "HKEY_CURRENT_USER";
        case 0x80000002: return "HKEY_LOCAL_MACHINE";
        case 0x80000003: return "HKEY_USERS";
        default: {
            auto it = env.handles.find(h);
            return it != env.handles.end() ? it->second : hex(h);
        }
    }
}

std::string sockaddr_text(Call& c, std::uint64_t sa) {
    if (!sa) return "NULL";
    std::uint8_t s[8] = {};
    c.e.memory().read(sa, s, 8);
    const unsigned fam = s[0] | (s[1] << 8), port = (s[2] << 8) | s[3];
    char b[64];
    if (fam == 2) std::snprintf(b, sizeof b, "%u.%u.%u.%u:%u", s[4], s[5], s[6], s[7], port);
    else std::snprintf(b, sizeof b, "family %u port %u", fam, port);
    return b;
}

std::string env_var(const std::string& name) {
    static const std::map<std::string, std::string> vars = {
        {"temp", "C:\\Users\\user\\AppData\\Local\\Temp"}, {"tmp", "C:\\Users\\user\\AppData\\Local\\Temp"},
        {"appdata", "C:\\Users\\user\\AppData\\Roaming"}, {"localappdata", "C:\\Users\\user\\AppData\\Local"},
        {"userprofile", "C:\\Users\\user"}, {"username", "user"}, {"computername", "DESKTOP-SANDBOX"},
        {"programdata", "C:\\ProgramData"}, {"systemroot", "C:\\Windows"}, {"windir", "C:\\Windows"},
        {"public", "C:\\Users\\Public"}, {"homedrive", "C:"}, {"systemdrive", "C:"}, {"comspec", "C:\\Windows\\system32\\cmd.exe"}};
    auto it = vars.find(lower(name));
    return it == vars.end() ? std::string() : it->second;
}

std::string expand_env(const std::string& s) {
    std::string out;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%') {
            const auto e = s.find('%', i + 1);
            if (e != std::string::npos) {
                const std::string v = env_var(s.substr(i + 1, e - i - 1));
                if (!v.empty()) { out += v; i = e; continue; }
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

bool is_persistence_key(const std::string& k) {
    const std::string l = lower(k);
    return l.find("\\currentversion\\run") != std::string::npos || l.find("\\winlogon") != std::string::npos ||
           l.find("\\services\\") != std::string::npos || l.find("\\image file execution options") != std::string::npos ||
           l.find("\\currentversion\\policies\\explorer\\run") != std::string::npos;
}

#define API(dll, name, tag) {dll, name, tag, []([[maybe_unused]] Call& c) -> std::uint64_t
#define END }
#define Q(dll, name) {dll, name, nullptr, []([[maybe_unused]] Call& c) -> std::uint64_t
#define QEND }

const std::vector<Api>& api_table() {
    static const std::vector<Api> table = {
        // ---------------------------------------------------------------- process / threads
        API("kernel32", "ExitProcess", "process") {
            const int code = static_cast<int>(c.arg(0));
            c.detail = "status=" + std::to_string(code);
            c.e.finish(StopReason::Exit, "status " + std::to_string(code), code & 0xff);
            return 0;
        } END,
        API("kernel32", "TerminateProcess", "process") {
            c.detail = "process=" + hex(c.arg(0)) + " code=" + std::to_string(static_cast<int>(c.arg(1)));
            if (c.arg(0) == ~0ull) c.e.finish(StopReason::Exit, "TerminateProcess", static_cast<int>(c.arg(1)) & 0xff);
            return 1;
        } END,
        Q("kernel32", "GetCurrentProcess") { return ~0ull; } QEND,
        Q("kernel32", "GetCurrentThread") { return ~1ull; } QEND,
        Q("kernel32", "GetCurrentProcessId") { return c.e.pid; } QEND,
        Q("kernel32", "GetCurrentThreadId") { return 1234; } QEND,
        API("kernel32", "CreateProcessA", "exec") {
            c.detail = "application=" + quote(c.sarg(0)) + " command line=" + quote(c.sarg(1)) + "  (not started)";
            c.put32(kTeb + 0x68, 5);
            return 0;
        } END,
        API("kernel32", "WinExec", "exec") { c.detail = quote(c.astr(c.arg(0))) + "  (not started)"; return 2; } END,
        API("kernel32", "CreateThread", "process") {
            c.detail = "start=" + hex(c.arg(2)) + " parameter=" + hex(c.arg(3)) + "  (thread not run)";
            c.put32(c.arg(5), 2000);
            return env_of(c).new_handle("thread");
        } END,
        API("kernel32", "OpenProcess", "injection") {
            c.detail = "pid=" + std::to_string(c.arg(2)) + " access=" + hex(c.arg(0));
            return env_of(c).new_handle("process " + std::to_string(c.arg(2)));
        } END,
        API("kernel32", "VirtualAllocEx", "injection") {
            c.detail = "process=" + hex(c.arg(0)) + " size=" + hex(c.arg(2)) + " protect=" + hex(c.arg(4));
            return 0x0000020000000000ull + (env_of(c).rand() & 0xfff0000);
        } END,
        API("kernel32", "WriteProcessMemory", "injection") {
            c.detail = "process=" + hex(c.arg(0)) + " address=" + hex(c.arg(1)) + " size=" + std::to_string(c.arg(3));
            c.put64(c.arg(4), c.arg(3));
            return 1;
        } END,
        API("kernel32", "ReadProcessMemory", "injection") { c.detail = "process=" + hex(c.arg(0)) + " address=" + hex(c.arg(1)); return 0; } END,
        API("kernel32", "CreateRemoteThread", "injection") {
            c.detail = "process=" + hex(c.arg(0)) + " start=" + hex(c.arg(3)) + "  (not run)";
            return env_of(c).new_handle("remote thread");
        } END,
        API("kernel32", "QueueUserAPC", "injection") { c.detail = "function=" + hex(c.arg(0)) + " thread=" + hex(c.arg(1)); return 1; } END,
        API("kernel32", "SetThreadContext", "injection") { c.detail = "thread=" + hex(c.arg(0)); return 1; } END,
        API("kernel32", "ResumeThread", "process") { c.detail = "thread=" + hex(c.arg(0)); return 1; } END,
        Q("kernel32", "WaitForSingleObject") { return 0; } QEND,
        Q("kernel32", "WaitForMultipleObjects") { return 0; } QEND,
        Q("kernel32", "CloseHandle") { env_of(c).handles.erase(c.arg(0)); return 1; } QEND,
        API("kernel32", "Sleep", "time") {
            const std::uint64_t ms = c.arg(0) & 0xffffffff;
            c.detail = std::to_string(ms) + " ms (skipped)";
            if (ms < 2000) c.suppress = true;
            return 0;
        } END,
        Q("kernel32", "SleepEx") { return 0; } QEND,

        // ---------------------------------------------------------------- modules
        API("kernel32", "LoadLibraryA", "resolve") {
            const std::string n = c.sarg(0);
            c.detail = quote(n);
            return env_of(c).module(n).base;
        } END,
        API("kernel32", "LoadLibraryExA", "resolve") {
            const std::string n = c.sarg(0);
            c.detail = quote(n);
            return env_of(c).module(n).base;
        } END,
        API("kernel32", "GetModuleHandleA", "resolve") {
            if (!c.arg(0)) { c.suppress = true; return env_of(c).modules[0].base; }
            const std::string n = c.sarg(0);
            c.detail = quote(n);
            Module* m = env_of(c).find_module(n);
            return m ? m->base : 0;
        } END,
        API("kernel32", "GetProcAddress", "resolve") {
            WinEnv& env = env_of(c);
            Module* m = nullptr;
            for (auto& x : env.modules)
                if (x.base == c.arg(0)) m = &x;
            const std::uint64_t p = c.arg(1);
            const std::string name = p < 0x10000 ? "ord" + std::to_string(p) : c.astr(p);
            c.detail = (m ? m->display : hex(c.arg(0))) + "!" + name;
            if (!m || m->image) return 0;
            return env.stub(*m, name);
        } END,
        Q("kernel32", "FreeLibrary") { return 1; } QEND,
        Q("kernel32", "GetModuleFileNameA") {
            return c.put_str(c.arg(1), env_of(c).image_path, c.arg(2) & 0xffffffff, c.wide);
        } QEND,
        Q("kernel32", "GetCommandLineA") { return c.wide ? env_of(c).cmdline_w : env_of(c).cmdline_a; } QEND,

        // ---------------------------------------------------------------- memory
        API("kernel32", "VirtualAlloc", "memory") {
            const std::uint64_t want = c.arg(0), size = c.arg(1), prot = c.arg(3) & 0xffffffff;
            std::uint8_t perm = kRead | kWrite;
            if (prot == 0x40 || prot == 0x20 || prot == 0x10 || prot == 0x80) perm |= kExec;
            if (prot == 0x02 || prot == 0x20) perm &= static_cast<std::uint8_t>(~kWrite);
            c.detail = "size=" + hex(size) + " protect=" + hex(prot) + (prot == 0x40 ? "  [PAGE_EXECUTE_READWRITE]" : "");
            if (!size || size > (512ull << 20)) return 0;
            std::uint64_t at = want & ~0xfffull;
            if (!at || !c.e.memory().is_mapped(at)) at = at ? at : c.e.memory().find_free(size, 0x20000000);
            if (!c.e.memory().range_mapped(at, size)) c.e.memory().map(at, size, perm);
            else c.e.memory().protect(at, size, perm);
            if (prot != 0x40 && prot != 0x10 && prot != 0x20) c.suppress = true;   // ordinary allocations are noise
            return at;
        } END,
        Q("kernel32", "VirtualFree") { return 1; } QEND,
        API("kernel32", "VirtualProtect", "memory") {
            const std::uint64_t addr = c.arg(0), size = c.arg(1), prot = c.arg(2) & 0xffffffff;
            std::uint8_t perm = 0;
            switch (prot) {
                case 0x01: perm = 0; break;
                case 0x02: perm = kRead; break;
                case 0x04: case 0x08: perm = kRead | kWrite; break;
                case 0x10: perm = kExec; break;
                case 0x20: perm = kRead | kExec; break;
                default: perm = kRead | kWrite | kExec; break;
            }
            const std::uint8_t old = c.e.memory().perm_at(addr);
            const std::uint32_t old_prot = (old & kExec) ? ((old & kWrite) ? 0x40 : 0x20) : ((old & kWrite) ? 0x04 : 0x02);
            c.detail = "address=" + hex(addr) + " size=" + hex(size) + " protect=" + hex(prot);
            if ((perm & kExec) && (old & kWrite)) c.detail += "  [writable memory made executable]";
            else c.suppress = true;   // CRT relocation fix-ups toggle protections routinely
            const std::uint64_t first = addr & ~0xfffull, last = (addr + std::max<std::uint64_t>(size, 1) + 0xfff) & ~0xfffull;
            if (!c.e.memory().range_mapped(first, last - first)) return 0;
            c.e.memory().protect(first, last - first, perm);
            c.put32(c.arg(3), old_prot);
            return 1;
        } END,
        Q("kernel32", "VirtualQuery") {
            const std::uint64_t addr = c.arg(0) & ~0xfffull, out = c.arg(1);
            const std::uint8_t p = c.e.memory().perm_at(addr);
            std::uint64_t end = addr;
            while (c.e.memory().is_mapped(end) && c.e.memory().perm_at(end) == p && end - addr < (1ull << 32)) end += 0x1000;
            const std::uint32_t prot = !c.e.memory().is_mapped(addr) ? 1 : (p & kExec) ? ((p & kWrite) ? 0x40 : 0x20) : ((p & kWrite) ? 0x04 : 0x02);
            std::uint8_t mbi[48] = {};
            std::memcpy(mbi, &addr, 8);
            std::memcpy(mbi + 8, &addr, 8);
            std::memcpy(mbi + 16, &prot, 4);
            const std::uint64_t region = end - addr;
            std::memcpy(mbi + 24, &region, 8);
            const std::uint32_t state = c.e.memory().is_mapped(addr) ? 0x1000 : 0x10000, type = 0x20000;
            std::memcpy(mbi + 32, &state, 4);
            std::memcpy(mbi + 36, &prot, 4);
            std::memcpy(mbi + 40, &type, 4);
            c.e.memory().write(out, mbi, std::min<std::uint64_t>(48, c.arg(2)));
            return 48;
        } QEND,
        Q("kernel32", "GetProcessHeap") { return 0x0000000000500000ull; } QEND,
        Q("kernel32", "HeapCreate") { return 0x0000000000510000ull; } QEND,
        Q("kernel32", "HeapAlloc") { return env_of(c).heap_alloc(c.arg(2), true); } QEND,
        Q("kernel32", "HeapFree") { return 1; } QEND,
        Q("kernel32", "HeapSize") { auto& a = env_of(c).allocs; auto it = a.find(c.arg(2)); return it == a.end() ? ~0ull : it->second; } QEND,
        Q("kernel32", "HeapReAlloc") {
            WinEnv& env = env_of(c);
            const std::uint64_t old = c.arg(2), n = c.arg(3);
            const std::uint64_t p = env.heap_alloc(n, true);
            if (auto it = env.allocs.find(old); it != env.allocs.end() && p) {
                std::vector<std::uint8_t> tmp(std::min(it->second, n));
                c.e.memory().read(old, tmp.data(), tmp.size());
                c.e.memory().write(p, tmp.data(), tmp.size());
            }
            return p;
        } QEND,
        Q("kernel32", "LocalAlloc") { return env_of(c).heap_alloc(c.arg(1), true); } QEND,
        Q("kernel32", "GlobalAlloc") { return env_of(c).heap_alloc(c.arg(1), true); } QEND,
        Q("kernel32", "LocalFree") { return 0; } QEND,
        Q("kernel32", "GlobalFree") { return 0; } QEND,
        Q("kernel32", "RtlMoveMemory") {
            std::vector<std::uint8_t> tmp(std::min<std::uint64_t>(c.arg(2), 64u << 20));
            c.e.memory().read(c.arg(1), tmp.data(), tmp.size());
            c.e.memory().write(c.arg(0), tmp.data(), tmp.size());
            return c.arg(0);
        } QEND,

        // ---------------------------------------------------------------- files and console
        Q("kernel32", "GetStdHandle") {
            const auto n = static_cast<std::int32_t>(c.arg(0));
            return n == -10 ? 0x10 : n == -11 ? 0x11 : n == -12 ? 0x12 : 0;
        } QEND,
        API("kernel32", "WriteFile", "file") {
            const std::uint64_t h = c.arg(0), n = c.arg(2) & 0xffffffff;
            std::string data(std::min<std::uint64_t>(n, 1u << 20), '\0');
            c.e.memory().read(c.arg(1), data.data(), data.size());
            c.put32(c.arg(3), static_cast<std::uint32_t>(n));
            if (h == 0x11 || h == 0x12) {
                c.e.write_output(data, h == 0x12);
                c.suppress = true;
                return 1;
            }
            auto it = env_of(c).handles.find(h);
            c.detail = "handle=" + hex(h) + (it != env_of(c).handles.end() ? " (" + it->second + ")" : "") + " " + std::to_string(n) + " bytes " + quote(data, 48);
            return 1;
        } END,
        Q("kernel32", "WriteConsoleA") {
            const std::uint64_t n = c.arg(2) & 0xffffffff;
            std::string s;
            if (c.wide) { s = c.wstr(c.arg(1), n); }
            else { s.resize(std::min<std::uint64_t>(n, 1u << 20)); c.e.memory().read(c.arg(1), s.data(), s.size()); }
            c.e.write_output(s, c.arg(0) == 0x12);
            c.put32(c.arg(3), static_cast<std::uint32_t>(n));
            return 1;
        } QEND,
        API("kernel32", "ReadFile", "file") { c.detail = "handle=" + hex(c.arg(0)); c.put32(c.arg(3), 0); return 1; } END,
        API("kernel32", "CreateFileA", "file") {
            const std::string path = c.sarg(0);
            const std::uint64_t access = c.arg(1) & 0xffffffff, disp = c.arg(4) & 0xffffffff;
            static const char* kDisp[] = {"?", "CREATE_NEW", "CREATE_ALWAYS", "OPEN_EXISTING", "OPEN_ALWAYS", "TRUNCATE_EXISTING"};
            c.detail = quote(path) + ((access & 0x40000000) ? " write" : "") + ((access & 0x80000000) ? " read" : "") + " " + (disp < 6 ? kDisp[disp] : "?");
            if (disp == 3 || disp == 5) { c.put32(kTeb + 0x68, 2); return ~0ull; }   // opening something that does not exist here
            return env_of(c).new_handle("file " + path);
        } END,
        API("kernel32", "DeleteFileA", "file") { c.detail = quote(c.sarg(0)); return 1; } END,
        API("kernel32", "CopyFileA", "file") { c.detail = quote(c.sarg(0)) + " -> " + quote(c.sarg(1)); return 1; } END,
        API("kernel32", "MoveFileA", "file") { c.detail = quote(c.sarg(0)) + " -> " + quote(c.sarg(1)); return 1; } END,
        API("kernel32", "MoveFileExA", "file") { c.detail = quote(c.sarg(0)) + " -> " + quote(c.sarg(1)); return 1; } END,
        API("kernel32", "CreateDirectoryA", "file") { c.detail = quote(c.sarg(0)); return 1; } END,
        API("kernel32", "SetFileAttributesA", "file") { c.detail = quote(c.sarg(0)) + " attributes=" + hex(c.arg(1)); return 1; } END,
        API("kernel32", "GetFileAttributesA", "file") { c.detail = quote(c.sarg(0)); c.put32(kTeb + 0x68, 2); return 0xffffffff; } END,
        API("kernel32", "FindFirstFileA", "file") { c.detail = quote(c.sarg(0)); return ~0ull; } END,
        Q("kernel32", "FindNextFileA") { return 0; } QEND,
        Q("kernel32", "FindClose") { return 1; } QEND,
        Q("kernel32", "GetTempPathA") { return c.put_str(c.arg(1), "C:\\Users\\user\\AppData\\Local\\Temp\\", c.arg(0) & 0xffffffff, c.wide); } QEND,
        Q("kernel32", "GetWindowsDirectoryA") { return c.put_str(c.arg(0), "C:\\Windows", c.arg(1) & 0xffffffff, c.wide); } QEND,
        Q("kernel32", "GetSystemDirectoryA") { return c.put_str(c.arg(0), "C:\\Windows\\system32", c.arg(1) & 0xffffffff, c.wide); } QEND,
        API("kernel32", "GetTempFileNameA", "file") {
            const std::string p = c.sarg(0) + "\\" + c.sarg(1).substr(0, 3) + "1A2B.tmp";
            c.detail = quote(p);
            c.put_str(c.arg(3), p, 260, c.wide);
            return 0x1a2b;
        } END,

        // ---------------------------------------------------------------- environment / probes
        API("kernel32", "GetEnvironmentVariableA", "probe") {
            const std::string n = c.sarg(0), v = env_var(n);
            c.detail = quote(n);
            if (v.empty()) return 0;
            return c.put_str(c.arg(1), v, c.arg(2) & 0xffffffff, c.wide);
        } END,
        Q("kernel32", "ExpandEnvironmentStringsA") {
            const std::string v = expand_env(c.sarg(0));
            c.put_str(c.arg(1), v, c.arg(2) & 0xffffffff, c.wide);
            return v.size() + 1;
        } QEND,
        API("kernel32", "GetComputerNameA", "probe") { c.put32(c.arg(1), 15); c.put_str(c.arg(0), "DESKTOP-SANDBOX", 16, c.wide); return 1; } END,
        API("kernel32", "IsDebuggerPresent", "anti-debug") { c.detail = "returned FALSE"; return 0; } END,
        API("kernel32", "CheckRemoteDebuggerPresent", "anti-debug") { c.put32(c.arg(1), 0); c.detail = "returned FALSE"; return 1; } END,
        API("kernel32", "OutputDebugStringA", "anti-debug") { c.detail = quote(c.sarg(0)); return 0; } END,
        API("kernel32", "GetTickCount", "time") { c.suppress = true; return 0x2000000 + c.e.instruction_count() / 10000; } END,
        API("kernel32", "GetTickCount64", "time") { c.suppress = true; return 0x2000000 + c.e.instruction_count() / 10000; } END,
        Q("kernel32", "QueryPerformanceCounter") { c.put64(c.arg(0), c.e.instruction_count() * 3); return 1; } QEND,
        Q("kernel32", "QueryPerformanceFrequency") { c.put64(c.arg(0), 10000000); return 1; } QEND,
        Q("kernel32", "GetSystemTimeAsFileTime") { c.put64(c.arg(0), 133400000000000000ull + c.e.instruction_count()); return 0; } QEND,
        Q("kernel32", "GetLocalTime") {
            const std::uint16_t t[8] = {2026, 12, 0, 13, 12, 0, 0, 0};
            c.e.memory().write(c.arg(0), t, 16);
            return 0;
        } QEND,
        Q("kernel32", "GetSystemTime") {
            const std::uint16_t t[8] = {2026, 12, 0, 13, 8, 0, 0, 0};
            c.e.memory().write(c.arg(0), t, 16);
            return 0;
        } QEND,
        API("kernel32", "GetSystemInfo", "probe") {
            std::uint8_t si[48] = {};
            const std::uint32_t page = 4096, cpus = 4;
            const std::uint64_t minaddr = 0x10000, maxaddr = 0x7ffffffeffffull, mask = 15;
            std::memcpy(si + 4, &page, 4);
            std::memcpy(si + 8, &minaddr, 8);
            std::memcpy(si + 16, &maxaddr, 8);
            std::memcpy(si + 24, &mask, 8);
            std::memcpy(si + 32, &cpus, 4);
            c.e.memory().write(c.arg(0), si, 48);
            c.detail = "4 processors";
            return 0;
        } END,
        API("kernel32", "GlobalMemoryStatusEx", "probe") {
            std::uint64_t total = 8ull << 30;
            c.e.memory().write(c.arg(0) + 8, &total, 8);
            c.detail = "8 GiB (sandbox-size checks)";
            return 1;
        } END,
        Q("kernel32", "GetVersion") { return 0x47bb000a; } QEND,
        Q("kernel32", "GetVersionExA") {
            const std::uint32_t v[4] = {0, 10, 0, 19045};
            c.e.memory().write(c.arg(0) + 4, &v[1], 12);
            return 1;
        } QEND,
        Q("kernel32", "GetLastError") { return c.get32(kTeb + 0x68); } QEND,
        Q("kernel32", "SetLastError") { c.put32(kTeb + 0x68, static_cast<std::uint32_t>(c.arg(0))); return 0; } QEND,
        API("kernel32", "CreateMutexA", "mutex") {
            c.detail = c.arg(2) ? quote(c.sarg(2)) : "(unnamed)";
            if (!c.arg(2)) c.suppress = true;
            c.put32(kTeb + 0x68, 0);
            return env_of(c).new_handle("mutex");
        } END,
        API("kernel32", "OpenMutexA", "mutex") { c.detail = quote(c.sarg(2)); c.put32(kTeb + 0x68, 2); return 0; } END,
        Q("kernel32", "CreateEventA") { return env_of(c).new_handle("event"); } QEND,
        Q("kernel32", "SetEvent") { return 1; } QEND,
        API("kernel32", "CreateToolhelp32Snapshot", "probe") { c.detail = "flags=" + hex(c.arg(0)) + " (process enumeration)"; return env_of(c).new_handle("snapshot"); } END,
        Q("kernel32", "Process32First") { return 0; } QEND,
        Q("kernel32", "Process32Next") { return 0; } QEND,
        Q("kernel32", "Process32FirstW") { return 0; } QEND,
        Q("kernel32", "Process32NextW") { return 0; } QEND,
        API("kernel32", "FindResourceA", "resolve") { c.detail = "name=" + (c.arg(1) < 0x10000 ? std::to_string(c.arg(1)) : quote(c.sarg(1))); return 0; } END,
        Q("kernel32", "SetUnhandledExceptionFilter") { return 0; } QEND,
        API("kernel32", "AddVectoredExceptionHandler", "anti-debug") { c.detail = "handler=" + hex(c.arg(1)); return 0x7000; } END,
        Q("kernel32", "SetErrorMode") { return 0; } QEND,
        Q("kernel32", "IsDBCSLeadByteEx") { return 0; } QEND,
        Q("kernel32", "IsProcessorFeaturePresent") { return c.arg(0) == 10 ? 1 : 0; } QEND,   // PF_XMMI64 (SSE2) only
        Q("kernel32", "InitializeCriticalSection") { return 0; } QEND,
        Q("kernel32", "InitializeCriticalSectionAndSpinCount") { return 1; } QEND,
        Q("kernel32", "InitializeCriticalSectionEx") { return 1; } QEND,
        Q("kernel32", "EnterCriticalSection") { return 0; } QEND,
        Q("kernel32", "LeaveCriticalSection") { return 0; } QEND,
        Q("kernel32", "DeleteCriticalSection") { return 0; } QEND,
        Q("kernel32", "TlsAlloc") { return env_of(c).next_tls++; } QEND,
        Q("kernel32", "TlsFree") { return 1; } QEND,
        Q("kernel32", "TlsGetValue") { auto& t = env_of(c).tls; auto it = t.find(static_cast<std::uint32_t>(c.arg(0))); return it == t.end() ? 0 : it->second; } QEND,
        Q("kernel32", "TlsSetValue") { env_of(c).tls[static_cast<std::uint32_t>(c.arg(0))] = c.arg(1); return 1; } QEND,
        Q("kernel32", "FlsAlloc") { return env_of(c).next_tls++; } QEND,
        Q("kernel32", "FlsGetValue") { auto& t = env_of(c).tls; auto it = t.find(static_cast<std::uint32_t>(c.arg(0))); return it == t.end() ? 0 : it->second; } QEND,
        Q("kernel32", "FlsSetValue") { env_of(c).tls[static_cast<std::uint32_t>(c.arg(0))] = c.arg(1); return 1; } QEND,
        Q("kernel32", "MultiByteToWideChar") {
            const std::uint64_t src = c.arg(2), dst = c.arg(4);
            const auto srclen = static_cast<std::int32_t>(c.arg(3));
            const auto dstlen = static_cast<std::int32_t>(c.arg(5));
            std::string s = srclen < 0 ? c.astr(src) + std::string(1, '\0') : std::string(static_cast<std::size_t>(srclen), '\0');
            if (srclen >= 0) c.e.memory().read(src, s.data(), s.size());
            if (dstlen == 0) return s.size();
            std::vector<std::uint16_t> w(std::min<std::size_t>(s.size(), static_cast<std::size_t>(dstlen)));
            for (std::size_t i = 0; i < w.size(); ++i) w[i] = static_cast<unsigned char>(s[i]);
            c.e.memory().write(dst, w.data(), w.size() * 2);
            return w.size();
        } QEND,
        Q("kernel32", "WideCharToMultiByte") {
            const std::uint64_t src = c.arg(2), dst = c.arg(4);
            const auto srclen = static_cast<std::int32_t>(c.arg(3));
            const auto dstlen = static_cast<std::int32_t>(c.arg(5));
            std::string s = srclen < 0 ? c.wstr(src) + std::string(1, '\0') : c.wstr(src, static_cast<std::size_t>(srclen));
            if (srclen >= 0) s.resize(static_cast<std::size_t>(srclen));
            if (dstlen == 0) return s.size();
            const std::size_t n = std::min<std::size_t>(s.size(), static_cast<std::size_t>(dstlen));
            c.e.memory().write(dst, s.data(), n);
            return n;
        } QEND,
        Q("kernel32", "lstrlenA") { return c.wide ? c.wstr(c.arg(0)).size() : c.astr(c.arg(0)).size(); } QEND,
        Q("kernel32", "lstrcpyA") { c.put_str(c.arg(0), c.sarg(1), 1u << 16, c.wide); return c.arg(0); } QEND,
        Q("kernel32", "lstrcatA") { c.put_str(c.arg(0), c.sarg(0) + c.sarg(1), 1u << 16, c.wide); return c.arg(0); } QEND,
        Q("kernel32", "lstrcmpA") { const auto a = c.sarg(0), b = c.sarg(1); return static_cast<std::uint64_t>(static_cast<std::int64_t>(a.compare(b) < 0 ? -1 : a == b ? 0 : 1)); } QEND,
        Q("kernel32", "lstrcmpiA") { const auto a = lower(c.sarg(0)), b = lower(c.sarg(1)); return static_cast<std::uint64_t>(static_cast<std::int64_t>(a.compare(b) < 0 ? -1 : a == b ? 0 : 1)); } QEND,

        // ---------------------------------------------------------------- ntdll
        API("ntdll", "NtQueryInformationProcess", "anti-debug") {
            const std::uint64_t cls = c.arg(1);
            c.detail = "class=" + std::to_string(cls) + (cls == 7 ? " (ProcessDebugPort)" : cls == 0x1e ? " (ProcessDebugObjectHandle)" : cls == 0x1f ? " (ProcessDebugFlags)" : "");
            if (cls == 0x1f) c.put32(c.arg(2), 1);
            else if (c.arg(2) && c.arg(3) >= 8) c.put64(c.arg(2), 0);
            if (cls != 7 && cls != 0x1e && cls != 0x1f) c.suppress = true;
            return cls == 0x1e ? 0xc0000353 : 0;
        } END,
        API("ntdll", "NtSetInformationThread", "anti-debug") {
            c.detail = "class=" + std::to_string(c.arg(1)) + (c.arg(1) == 0x11 ? " (ThreadHideFromDebugger)" : "");
            return 0;
        } END,
        API("ntdll", "NtAllocateVirtualMemory", "memory") { c.detail = "process=" + hex(c.arg(0)) + " protect=" + hex(c.arg(5)); return 0xc0000002; } END,
        API("ntdll", "NtWriteVirtualMemory", "injection") { c.detail = "process=" + hex(c.arg(0)) + " address=" + hex(c.arg(1)); return 0; } END,
        API("ntdll", "NtCreateThreadEx", "injection") { c.detail = "process=" + hex(c.arg(3)) + " start=" + hex(c.arg(4)); return 0xc0000002; } END,
        API("ntdll", "NtUnmapViewOfSection", "injection") { c.detail = "process=" + hex(c.arg(0)) + " base=" + hex(c.arg(1)) + " (process hollowing)"; return 0; } END,
        API("ntdll", "RtlAdjustPrivilege", "privilege") { c.detail = "privilege=" + std::to_string(c.arg(0)) + (c.arg(0) == 20 ? " (SeDebugPrivilege)" : ""); return 0; } END,
        Q("ntdll", "RtlGetVersion") { const std::uint32_t v[4] = {0, 10, 0, 19045}; c.e.memory().write(c.arg(0) + 4, &v[1], 12); return 0; } QEND,
        API("ntdll", "NtDelayExecution", "time") { c.detail = "(skipped)"; return 0; } END,
        Q("ntdll", "RtlZeroMemory") { std::vector<std::uint8_t> z(std::min<std::uint64_t>(c.arg(1), 64u << 20), 0); c.e.memory().write(c.arg(0), z.data(), z.size()); return 0; } QEND,

        // ---------------------------------------------------------------- registry and services
        API("advapi32", "RegOpenKeyExA", "registry") {
            const std::string key = root_key(c.arg(0), env_of(c)) + "\\" + c.sarg(1);
            c.detail = quote(key);
            c.put64(c.arg(4), env_of(c).new_handle(key));
            return 0;
        } END,
        API("advapi32", "RegCreateKeyExA", "registry") {
            const std::string key = root_key(c.arg(0), env_of(c)) + "\\" + c.sarg(1);
            c.detail = quote(key);
            c.put64(c.arg(7), env_of(c).new_handle(key));
            return 0;
        } END,
        API("advapi32", "RegSetValueExA", "registry") {
            const std::string key = root_key(c.arg(0), env_of(c));
            const std::string name = c.sarg(1);
            const std::uint64_t type = c.arg(3) & 0xffffffff;
            std::string value;
            if (type == 1 || type == 2) value = c.wide ? c.wstr(c.arg(4)) : c.astr(c.arg(4));
            else value = std::to_string(c.arg(5) & 0xffffffff) + " bytes";
            c.detail = quote(key + "\\" + name) + " = " + quote(value);
            if (is_persistence_key(key)) c.detail += "  [autostart location]";
            return 0;
        } END,
        API("advapi32", "RegQueryValueExA", "registry") { c.detail = quote(root_key(c.arg(0), env_of(c)) + "\\" + c.sarg(1)); return 2; } END,
        API("advapi32", "RegDeleteValueA", "registry") { c.detail = quote(root_key(c.arg(0), env_of(c)) + "\\" + c.sarg(1)); return 0; } END,
        Q("advapi32", "RegCloseKey") { return 0; } QEND,
        API("advapi32", "OpenSCManagerA", "persistence") { c.suppress = true; return env_of(c).new_handle("service manager"); } END,
        API("advapi32", "CreateServiceA", "persistence") {
            c.detail = "name=" + quote(c.sarg(1)) + " binary=" + quote(c.str(c.arg(7)));
            return env_of(c).new_handle("service");
        } END,
        API("advapi32", "StartServiceA", "persistence") { c.detail = "service=" + hex(c.arg(0)); return 1; } END,
        Q("advapi32", "CloseServiceHandle") { return 1; } QEND,
        API("advapi32", "OpenProcessToken", "privilege") { c.suppress = true; c.put64(c.arg(2), env_of(c).new_handle("token")); return 1; } END,
        API("advapi32", "LookupPrivilegeValueA", "privilege") { c.detail = quote(c.sarg(1)); return 1; } END,
        API("advapi32", "AdjustTokenPrivileges", "privilege") { c.detail = "token=" + hex(c.arg(0)); return 1; } END,
        API("advapi32", "GetUserNameA", "probe") { c.put32(c.arg(1), 5); c.put_str(c.arg(0), "user", 5, c.wide); return 1; } END,
        API("advapi32", "CryptAcquireContextA", "crypto") { c.put64(c.arg(0), env_of(c).new_handle("crypt provider")); return 1; } END,
        API("advapi32", "CryptGenKey", "crypto") { c.detail = "algorithm=" + hex(c.arg(1)); c.put64(c.arg(3), env_of(c).new_handle("key")); return 1; } END,
        API("advapi32", "CryptImportKey", "crypto") { c.put64(c.arg(5), env_of(c).new_handle("key")); return 1; } END,
        API("advapi32", "CryptEncrypt", "crypto") { c.detail = "key=" + hex(c.arg(0)); return 1; } END,
        API("advapi32", "CryptDecrypt", "crypto") { c.detail = "key=" + hex(c.arg(0)); return 1; } END,

        // ---------------------------------------------------------------- network
        Q("ws2_32", "WSAStartup") { return 0; } QEND,
        Q("ws2_32", "WSACleanup") { return 0; } QEND,
        API("ws2_32", "socket", "network") {
            c.detail = "af=" + std::to_string(c.arg(0)) + " type=" + std::to_string(c.arg(1)) + " protocol=" + std::to_string(c.arg(2));
            return env_of(c).new_handle("socket");
        } END,
        API("ws2_32", "WSASocketA", "network") { c.detail = "af=" + std::to_string(c.arg(0)) + " type=" + std::to_string(c.arg(1)); return env_of(c).new_handle("socket"); } END,
        API("ws2_32", "connect", "network") {
            c.detail = "socket=" + hex(c.arg(0)) + " " + sockaddr_text(c, c.arg(1)) + "  (refused)";
            c.put32(kTeb + 0x68, 10061);
            return 0xffffffff;
        } END,
        API("ws2_32", "WSAConnect", "network") { c.detail = "socket=" + hex(c.arg(0)) + " " + sockaddr_text(c, c.arg(1)) + "  (refused)"; return 0xffffffff; } END,
        API("ws2_32", "bind", "network") { c.detail = "socket=" + hex(c.arg(0)) + " " + sockaddr_text(c, c.arg(1)); return 0; } END,
        API("ws2_32", "listen", "network") { c.detail = "socket=" + hex(c.arg(0)); return 0; } END,
        API("ws2_32", "send", "network") {
            std::string data(std::min<std::uint64_t>(c.arg(2) & 0xffffffff, 4096), '\0');
            c.e.memory().read(c.arg(1), data.data(), data.size());
            c.detail = "socket=" + hex(c.arg(0)) + " " + quote(data, 120);
            return c.arg(2) & 0xffffffff;
        } END,
        API("ws2_32", "recv", "network") { c.detail = "socket=" + hex(c.arg(0)); return 0; } END,
        Q("ws2_32", "closesocket") { return 0; } QEND,
        API("ws2_32", "gethostbyname", "network") { c.detail = "DNS lookup " + quote(c.astr(c.arg(0))); return 0; } END,
        API("ws2_32", "getaddrinfo", "network") { c.detail = "DNS lookup " + quote(c.astr(c.arg(0))) + " service " + quote(c.astr(c.arg(1))); return 11001; } END,
        Q("ws2_32", "inet_addr") {
            unsigned a = 0, b = 0, cc = 0, d = 0;
            if (std::sscanf(c.astr(c.arg(0), 32).c_str(), "%u.%u.%u.%u", &a, &b, &cc, &d) != 4) return 0xffffffff;
            return (d << 24) | (cc << 16) | (b << 8) | a;
        } QEND,
        Q("ws2_32", "htons") { const auto v = static_cast<std::uint16_t>(c.arg(0)); return static_cast<std::uint16_t>((v << 8) | (v >> 8)); } QEND,
        Q("ws2_32", "ntohs") { const auto v = static_cast<std::uint16_t>(c.arg(0)); return static_cast<std::uint16_t>((v << 8) | (v >> 8)); } QEND,
        Q("ws2_32", "htonl") { return __builtin_bswap32(static_cast<std::uint32_t>(c.arg(0))); } QEND,
        Q("ws2_32", "WSAGetLastError") { return 10061; } QEND,
        API("wininet", "InternetOpenA", "network") { c.detail = "user agent " + quote(c.sarg(0)); return env_of(c).new_handle("internet"); } END,
        API("wininet", "InternetOpenUrlA", "network") { c.detail = quote(c.sarg(1)) + "  (failed)"; return 0; } END,
        API("wininet", "InternetConnectA", "network") { c.detail = quote(c.sarg(1)) + " port " + std::to_string(c.arg(2) & 0xffff); return env_of(c).new_handle("connection"); } END,
        API("wininet", "HttpOpenRequestA", "network") { c.detail = quote(c.sarg(1)) + " " + quote(c.sarg(2)); return env_of(c).new_handle("request"); } END,
        API("wininet", "HttpSendRequestA", "network") { c.detail = "(failed)"; return 0; } END,
        Q("wininet", "InternetReadFile") { c.put32(c.arg(3), 0); return 0; } QEND,
        Q("wininet", "InternetCloseHandle") { return 1; } QEND,
        API("winhttp", "WinHttpOpen", "network") { c.detail = "user agent " + quote(c.wstr(c.arg(0))); return env_of(c).new_handle("winhttp"); } END,
        API("winhttp", "WinHttpConnect", "network") { c.detail = quote(c.wstr(c.arg(1))) + " port " + std::to_string(c.arg(2) & 0xffff); return env_of(c).new_handle("connection"); } END,
        API("winhttp", "WinHttpOpenRequest", "network") { c.detail = quote(c.wstr(c.arg(1))) + " " + quote(c.wstr(c.arg(2))); return env_of(c).new_handle("request"); } END,
        API("winhttp", "WinHttpSendRequest", "network") { c.detail = "(failed)"; return 0; } END,
        API("urlmon", "URLDownloadToFileA", "network") {
            c.detail = quote(c.sarg(1)) + " -> " + quote(c.sarg(2)) + "  (download refused)";
            return 0x800c0005;
        } END,

        // ---------------------------------------------------------------- shell and UI
        API("shell32", "ShellExecuteA", "exec") {
            c.detail = "operation=" + quote(c.sarg(1)) + " file=" + quote(c.sarg(2)) + " parameters=" + quote(c.sarg(3)) + "  (not started)";
            return 2;
        } END,
        API("shell32", "ShellExecuteExA", "exec") {
            const std::uint64_t info = c.arg(0);
            c.detail = "verb=" + quote(c.str(c.get64(info + 0x10))) + " file=" + quote(c.str(c.get64(info + 0x18))) +
                       " parameters=" + quote(c.str(c.get64(info + 0x20))) + "  (not started)";
            return 0;
        } END,
        Q("shell32", "SHGetFolderPathA") {
            const std::uint64_t csidl = c.arg(1) & 0xff;
            const std::string p = csidl == 0x1a ? "C:\\Users\\user\\AppData\\Roaming" : csidl == 0x1c ? "C:\\Users\\user\\AppData\\Local"
                                : csidl == 0x07 ? "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"
                                : csidl == 0x23 ? "C:\\ProgramData" : "C:\\Users\\user\\Documents";
            c.put_str(c.arg(4), p, 260, c.wide);
            return 0;
        } QEND,
        API("user32", "MessageBoxA", "ui") { c.detail = "title=" + quote(c.sarg(2)) + " text=" + quote(c.sarg(1)); return 1; } END,
        API("user32", "GetAsyncKeyState", "spy") {
            if (!env_of(c).logged_once.insert("GetAsyncKeyState").second) c.suppress = true;
            c.detail = "keyboard polling (keylogger pattern)";
            return 0;
        } END,
        API("user32", "SetWindowsHookExA", "spy") {
            const auto id = static_cast<std::int32_t>(c.arg(0));
            c.detail = "hook=" + std::to_string(id) + (id == 13 ? " (WH_KEYBOARD_LL: keylogger)" : id == 14 ? " (WH_MOUSE_LL)" : "");
            return env_of(c).new_handle("hook");
        } END,
        API("user32", "FindWindowA", "anti-debug") { c.detail = "class=" + quote(c.sarg(0)) + " title=" + quote(c.sarg(1)); return 0; } END,
        API("user32", "GetCursorPos", "probe") { c.put32(c.arg(0), 640); c.put32(c.arg(0) + 4, 400); c.suppress = !env_of(c).logged_once.insert("cursor").second; c.detail = "(user activity check)"; return 1; } END,
        Q("user32", "GetSystemMetrics") { return c.arg(0) == 0 ? 1920 : c.arg(0) == 1 ? 1080 : 0; } QEND,
        Q("user32", "GetForegroundWindow") { return 0x10010; } QEND,
        Q("user32", "wsprintfA") {
            const std::string s = format_varargs(c, 1, c.wide);
            c.put_str(c.arg(0), s, 1024, c.wide);
            return s.size();
        } QEND,

        // ---------------------------------------------------------------- C runtime
        API("msvcrt", "exit", "process") {
            const int code = static_cast<int>(c.arg(0));
            c.detail = "status=" + std::to_string(code);
            c.e.finish(StopReason::Exit, "status " + std::to_string(code), code & 0xff);
            return 0;
        } END,
        API("msvcrt", "_exit", "process") { const int code = static_cast<int>(c.arg(0)); c.e.finish(StopReason::Exit, "status " + std::to_string(code), code & 0xff); return 0; } END,
        API("msvcrt", "abort", "process") { c.e.finish(StopReason::Exit, "abort()", 3); return 0; } END,
        API("msvcrt", "_amsg_exit", "process") { c.e.finish(StopReason::Exit, "runtime error " + std::to_string(c.arg(0)), 255); return 0; } END,
        Q("msvcrt", "_cexit") { return 0; } QEND,
        API("msvcrt", "system", "exec") { c.detail = quote(c.astr(c.arg(0))) + "  (not run)"; return ~0ull; } END,
        Q("msvcrt", "__getmainargs") {
            WinEnv& env = env_of(c);
            std::vector<std::string> args;
            std::string cur;
            for (char ch : env.command_line) {
                if (ch == ' ' && !cur.empty()) { args.push_back(cur); cur.clear(); }
                else if (ch != ' ') cur.push_back(ch);
            }
            if (!cur.empty()) args.push_back(cur);
            const std::uint64_t argv = env.heap_alloc(8 * (args.size() + 1));
            for (std::size_t i = 0; i < args.size(); ++i) {
                const std::uint64_t s = env.alloc_string(args[i], c.wide);
                c.e.memory().write(argv + 8 * i, &s, 8);
            }
            const std::uint64_t envp = env.heap_alloc(8);
            c.put32(c.arg(0), static_cast<std::uint32_t>(args.size()));
            c.put64(c.arg(1), argv);
            c.put64(c.arg(2), envp);
            return 0;
        } QEND,
        Q("msvcrt", "__wgetmainargs") { return 0; } QEND,
        Q("msvcrt", "_initterm") {
            std::vector<std::uint64_t> fns;
            for (std::uint64_t p = c.arg(0); p < c.arg(1) && fns.size() < 4096; p += 8) fns.push_back(c.get64(p));
            env_of(c).run_callbacks(c, fns, 0, 0, 0, 0);
            return 0;
        } QEND,
        Q("msvcrt", "_initterm_e") {
            std::vector<std::uint64_t> fns;
            for (std::uint64_t p = c.arg(0); p < c.arg(1) && fns.size() < 4096; p += 8) fns.push_back(c.get64(p));
            env_of(c).run_callbacks(c, fns, 0, 0, 0, 0);
            return 0;
        } QEND,
        Q("msvcrt", "__set_app_type") { return 0; } QEND,
        Q("msvcrt", "__setusermatherr") { return 0; } QEND,
        Q("msvcrt", "_set_invalid_parameter_handler") { return 0; } QEND,
        Q("msvcrt", "__iob_func") { return kIob; } QEND,
        Q("msvcrt", "__acrt_iob_func") { return kIob + 0x30 * (c.arg(0) & 3); } QEND,
        Q("msvcrt", "_errno") { return kIob + 0xf0; } QEND,
        Q("msvcrt", "signal") { return 0; } QEND,
        Q("msvcrt", "_lock") { return 0; } QEND,
        Q("msvcrt", "_unlock") { return 0; } QEND,
        Q("msvcrt", "_onexit") { return c.arg(0); } QEND,
        Q("msvcrt", "atexit") { return 0; } QEND,
        Q("msvcrt", "___lc_codepage_func") { return 0; } QEND,
        Q("msvcrt", "___mb_cur_max_func") { return 1; } QEND,
        Q("msvcrt", "localeconv") {
            // struct lconv: decimal_point, thousands_sep, ... (char* each)
            const std::uint64_t lc = kIob + 0x200, dot = kIob + 0x300;
            const char d[2] = {'.', 0};
            c.e.memory().write(dot, d, 2);
            c.e.memory().write(lc, &dot, 8);
            const std::uint64_t empty = dot + 1;
            for (int k = 1; k < 10; ++k) c.e.memory().write(lc + 8 * k, &empty, 8);
            return lc;
        } QEND,
        Q("msvcrt", "strerror") { return kIob + 0x310; } QEND,
        Q("msvcrt", "malloc") { return env_of(c).heap_alloc(c.arg(0), false); } QEND,
        Q("msvcrt", "calloc") { return env_of(c).heap_alloc(c.arg(0) * c.arg(1), true); } QEND,
        Q("msvcrt", "free") { return 0; } QEND,
        Q("msvcrt", "realloc") {
            WinEnv& env = env_of(c);
            const std::uint64_t p = env.heap_alloc(c.arg(1), false);
            if (auto it = env.allocs.find(c.arg(0)); it != env.allocs.end() && p) {
                std::vector<std::uint8_t> tmp(std::min(it->second, c.arg(1)));
                c.e.memory().read(c.arg(0), tmp.data(), tmp.size());
                c.e.memory().write(p, tmp.data(), tmp.size());
            }
            return p;
        } QEND,
        Q("msvcrt", "memcpy") {
            std::vector<std::uint8_t> tmp(std::min<std::uint64_t>(c.arg(2), 64u << 20));
            c.e.memory().read(c.arg(1), tmp.data(), tmp.size());
            c.e.memory().write(c.arg(0), tmp.data(), tmp.size());
            return c.arg(0);
        } QEND,
        Q("msvcrt", "memmove") {
            std::vector<std::uint8_t> tmp(std::min<std::uint64_t>(c.arg(2), 64u << 20));
            c.e.memory().read(c.arg(1), tmp.data(), tmp.size());
            c.e.memory().write(c.arg(0), tmp.data(), tmp.size());
            return c.arg(0);
        } QEND,
        Q("msvcrt", "memset") {
            std::vector<std::uint8_t> tmp(std::min<std::uint64_t>(c.arg(2), 64u << 20), static_cast<std::uint8_t>(c.arg(1)));
            c.e.memory().write(c.arg(0), tmp.data(), tmp.size());
            return c.arg(0);
        } QEND,
        Q("msvcrt", "memcmp") {
            std::vector<std::uint8_t> a(std::min<std::uint64_t>(c.arg(2), 64u << 20)), b(a.size());
            c.e.memory().read(c.arg(0), a.data(), a.size());
            c.e.memory().read(c.arg(1), b.data(), b.size());
            const int r = std::memcmp(a.data(), b.data(), a.size());
            return static_cast<std::uint64_t>(static_cast<std::int64_t>(r));
        } QEND,
        Q("msvcrt", "strlen") { return c.astr(c.arg(0), 1u << 20).size(); } QEND,
        Q("msvcrt", "wcslen") { return c.wstr(c.arg(0), 1u << 20).size(); } QEND,
        Q("msvcrt", "strcmp") { const int r = c.astr(c.arg(0)).compare(c.astr(c.arg(1))); return static_cast<std::uint64_t>(static_cast<std::int64_t>(r < 0 ? -1 : r > 0)); } QEND,
        Q("msvcrt", "strncmp") {
            const int r = c.astr(c.arg(0), c.arg(2)).compare(c.astr(c.arg(1), c.arg(2)));
            return static_cast<std::uint64_t>(static_cast<std::int64_t>(r < 0 ? -1 : r > 0));
        } QEND,
        Q("msvcrt", "_stricmp") { const int r = lower(c.astr(c.arg(0))).compare(lower(c.astr(c.arg(1)))); return static_cast<std::uint64_t>(static_cast<std::int64_t>(r < 0 ? -1 : r > 0)); } QEND,
        Q("msvcrt", "strcpy") { const std::string s = c.astr(c.arg(1)); c.e.memory().write(c.arg(0), s.c_str(), s.size() + 1); return c.arg(0); } QEND,
        Q("msvcrt", "strcat") { const std::string s = c.astr(c.arg(0)) + c.astr(c.arg(1)); c.e.memory().write(c.arg(0), s.c_str(), s.size() + 1); return c.arg(0); } QEND,
        Q("msvcrt", "strchr") {
            const std::string s = c.astr(c.arg(0));
            const auto p = s.find(static_cast<char>(c.arg(1)));
            return p == std::string::npos ? 0 : c.arg(0) + p;
        } QEND,
        Q("msvcrt", "strstr") {
            const std::string s = c.astr(c.arg(0));
            const auto p = s.find(c.astr(c.arg(1)));
            return p == std::string::npos ? 0 : c.arg(0) + p;
        } QEND,
        Q("msvcrt", "atoi") { return static_cast<std::uint64_t>(static_cast<std::int64_t>(std::atoi(c.astr(c.arg(0), 64).c_str()))); } QEND,
        Q("msvcrt", "strtol") { return static_cast<std::uint64_t>(std::strtol(c.astr(c.arg(0), 64).c_str(), nullptr, static_cast<int>(c.arg(2)))); } QEND,
        Q("msvcrt", "rand") { return env_of(c).rand() & 0x7fff; } QEND,
        Q("msvcrt", "srand") { return 0; } QEND,
        Q("msvcrt", "time") { c.put64(c.arg(0), 1765600000); return 1765600000; } QEND,
        Q("msvcrt", "printf") { const std::string s = format_varargs(c, 0, false); c.e.write_output(s); return s.size(); } QEND,
        Q("msvcrt", "wprintf") { const std::string s = format_varargs(c, 0, true); c.e.write_output(s); return s.size(); } QEND,
        Q("msvcrt", "puts") { c.e.write_output(c.astr(c.arg(0), 1u << 20) + "\n"); return 0; } QEND,
        Q("msvcrt", "putchar") { c.e.write_output(std::string(1, static_cast<char>(c.arg(0)))); return c.arg(0) & 0xff; } QEND,
        Q("msvcrt", "fprintf") { const std::string s = format_varargs(c, 1, false); out_stream(c, c.arg(0), s); return s.size(); } QEND,
        Q("msvcrt", "vfprintf") { const std::string s = format_valist(c, c.arg(1), c.arg(2), false); out_stream(c, c.arg(0), s); return s.size(); } QEND,
        Q("msvcrt", "vprintf") { const std::string s = format_valist(c, c.arg(0), c.arg(1), false); c.e.write_output(s); return s.size(); } QEND,
        Q("msvcrt", "fputs") { out_stream(c, c.arg(1), c.astr(c.arg(0), 1u << 20)); return 0; } QEND,
        Q("msvcrt", "fputc") { out_stream(c, c.arg(1), std::string(1, static_cast<char>(c.arg(0)))); return c.arg(0) & 0xff; } QEND,
        Q("msvcrt", "fwrite") {
            std::string s(std::min<std::uint64_t>(c.arg(1) * c.arg(2), 1u << 20), '\0');
            c.e.memory().read(c.arg(0), s.data(), s.size());
            out_stream(c, c.arg(3), s);
            return c.arg(2);
        } QEND,
        Q("msvcrt", "fflush") { return 0; } QEND,
        Q("msvcrt", "sprintf") { const std::string s = format_varargs(c, 1, false); c.put_str(c.arg(0), s, s.size() + 1, false); return s.size(); } QEND,
        Q("msvcrt", "_snprintf") { const std::string s = format_varargs(c, 2, false); c.put_str(c.arg(0), s, c.arg(1), false); return s.size(); } QEND,
        Q("msvcrt", "snprintf") { const std::string s = format_varargs(c, 2, false); c.put_str(c.arg(0), s, c.arg(1), false); return s.size(); } QEND,
        Q("msvcrt", "vsprintf") { const std::string s = format_valist(c, c.arg(1), c.arg(2), false); c.put_str(c.arg(0), s, s.size() + 1, false); return s.size(); } QEND,
        Q("msvcrt", "vsnprintf") { const std::string s = format_valist(c, c.arg(2), c.arg(3), false); c.put_str(c.arg(0), s, c.arg(1), false); return s.size(); } QEND,
        Q("msvcrt", "_vsnprintf") { const std::string s = format_valist(c, c.arg(2), c.arg(3), false); c.put_str(c.arg(0), s, c.arg(1), false); return s.size(); } QEND,
        API("msvcrt", "__C_specific_handler", "process") { c.e.finish(StopReason::Unsupported, "structured exception handling (__C_specific_handler)"); return 1; } END,
    };
    return table;
}

#undef API
#undef END
#undef Q
#undef QEND

WinEnv& attach_env(Emulator& emu) {
    auto env = std::make_shared<WinEnv>(emu);
    WinEnv& ref = *env;
    emu.os_state = env;
    emu.os = Emulator::Os::Windows;
    return ref;
}

void start(WinEnv& env, std::vector<std::uint64_t> fns, std::uint64_t a0, std::uint64_t a1, std::uint64_t a2) {
    auto& cpu = env.e.cpu();
    cpu.gpr[RSP] = kStackTop - 0x1000;   // 16-byte aligned; the first call pushes a return address
    env.chains.push_back({std::move(fns), 0, a0, a1, a2, env.exit_stub, 0});
    env.call_next();
}

}  // namespace

void Emulator::windows_syscall() {
    // direct system calls bypass every API hook: a classic EDR-evasion technique
    SyscallEvent ev;
    ev.index = icount_;
    ev.rip = current_rip_;
    ev.number = cpu_.gpr[RAX] & 0xffff;
    ev.name = "direct syscall";
    ev.detail = "number " + hex(ev.number) + " (bypasses ntdll; not executed)";
    ev.result = static_cast<std::int64_t>(0xc0000002);
    ev.tag = "evasion";
    record(std::move(ev));
    cpu_.gpr[RAX] = 0xc0000002;   // STATUS_NOT_IMPLEMENTED
    cpu_.gpr[RCX] = cpu_.rip;
    cpu_.gpr[R11] = cpu_.rflags;
}

void load_pe(Emulator& emu, const std::vector<std::uint8_t>& f, const std::string& command_line) {
    if (!is_pe(f)) throw LoadError("not a PE file");
    auto rd = [&](std::uint64_t off, unsigned n) -> std::uint64_t {
        if (off > f.size() || f.size() - off < n) throw LoadError("truncated PE file");
        std::uint64_t v = 0;
        for (unsigned i = 0; i < n; ++i) v |= std::uint64_t(f[off + i]) << (8 * i);
        return v;
    };
    const std::uint64_t pe = rd(0x3c, 4);
    if (rd(pe + 4, 2) != 0x8664) throw LoadError("only x86-64 PE files can be emulated");
    const std::uint64_t nsec = rd(pe + 6, 2), optsize = rd(pe + 20, 2), ch = rd(pe + 22, 2), opt = pe + 24;
    if (rd(opt, 2) != 0x20b) throw LoadError("not a PE32+ image");
    if (ch & 0x2000) throw LoadError("DLLs cannot be run directly");
    const std::uint64_t base = rd(opt + 24, 8), entry = rd(opt + 16, 4), image_size = rd(opt + 56, 4), header_size = rd(opt + 60, 4);
    if (image_size == 0 || image_size > (1ull << 30)) throw LoadError("bad SizeOfImage");
    const std::uint64_t ndirs = std::min<std::uint64_t>(rd(opt + 108, 4), 16);
    auto dir = [&](unsigned i) -> std::pair<std::uint64_t, std::uint64_t> {
        if (i >= ndirs) return {0, 0};
        return {rd(opt + 112 + 8ull * i, 4), rd(opt + 116 + 8ull * i, 4)};
    };
    Memory& mem = emu.memory();
    mem.map(base, image_size, kRead);
    mem.poke(base, f.data(), std::min<std::uint64_t>(std::min<std::uint64_t>(header_size, f.size()), image_size));
    if (nsec > 96) throw LoadError("too many sections");
    for (std::uint64_t i = 0; i < nsec; ++i) {
        const std::uint64_t s = opt + optsize + 40 * i;
        const std::uint64_t vsize = rd(s + 8, 4), va = rd(s + 12, 4), rawsize = rd(s + 16, 4), rawptr = rd(s + 20, 4), flags = rd(s + 36, 4);
        const std::uint64_t span = std::max(vsize, rawsize);
        if (va + span > image_size + 0x1000) throw LoadError("section outside the image");
        const std::uint8_t perm = static_cast<std::uint8_t>(((flags & 0x40000000) ? kRead : 0) | ((flags & 0x80000000) ? kWrite : 0) | ((flags & 0x20000000) ? kExec : 0));
        if (span) mem.protect(base + va, span, perm ? perm : static_cast<std::uint8_t>(kRead));
        const std::uint64_t n = std::min({rawsize, vsize ? vsize : rawsize, rawptr < f.size() ? f.size() - rawptr : 0});
        if (n) mem.poke(base + va, f.data() + rawptr, n);
    }

    WinEnv& env = attach_env(emu);
    env.command_line = command_line;
    env.build_process(base, image_size);

    // imports
    auto read_bytes = [&](std::uint64_t va, std::size_t n) {
        std::vector<std::uint8_t> v(n);
        mem.peek(va, v.data(), n);
        return v;
    };
    auto read64 = [&](std::uint64_t va) { std::uint64_t v = 0; mem.peek(va, &v, 8); return v; };
    auto read32 = [&](std::uint64_t va) { std::uint32_t v = 0; mem.peek(va, &v, 4); return v; };
    if (const auto [rva, size] = dir(1); rva) {
        (void)size;
        for (std::uint64_t d = base + rva, k = 0; k < 1024; ++k, d += 20) {
            const std::uint64_t ilt = read32(d), name = read32(d + 12), ft = read32(d + 16);
            if (!ilt && !name && !ft) break;
            Module& m = env.module(mem.read_cstring(base + name, 256));
            for (std::uint64_t t = 0; t < 8192; ++t) {
                const std::uint64_t thunk = read64(base + (ilt ? ilt : ft) + 8 * t);
                if (!thunk) break;
                const std::string fn = (thunk >> 63) ? "ord" + std::to_string(thunk & 0xffff) : mem.read_cstring(base + (thunk & 0x7fffffff) + 2, 256);
                const std::uint64_t addr = env.stub(m, fn);
                mem.poke(base + ft + 8 * t, &addr, 8);
            }
        }
    }
    (void)read_bytes;

    // static TLS: allocate the block, point gs:[0x58] at it, collect callbacks
    std::vector<std::uint64_t> callbacks;
    if (const auto [rva, size] = dir(9); rva && size >= 40) {
        const std::uint64_t t = base + rva;
        const std::uint64_t start = read64(t), end = read64(t + 8), index = read64(t + 16), cbs = read64(t + 24);
        const std::uint64_t zero = read32(t + 32);
        const std::uint64_t len = end > start && end - start < (64u << 20) ? end - start : 0;
        const std::uint64_t block = env.heap_alloc(len + zero + 16, true);
        if (len) {
            std::vector<std::uint8_t> data(len);
            mem.peek(start, data.data(), len);
            mem.poke(block, data.data(), len);
        }
        const std::uint64_t array = env.heap_alloc(64, true);
        mem.poke(array, &block, 8);
        mem.poke(kTeb + 0x58, &array, 8);
        if (index && mem.is_mapped(index)) {
            const std::uint32_t zero_index = 0;
            mem.poke(index, &zero_index, 4);
        }
        for (std::uint64_t p = cbs; p && callbacks.size() < 64; p += 8) {
            const std::uint64_t fn = read64(p);
            if (!fn) break;
            callbacks.push_back(fn);
        }
    }
    emu.begin_tracking();
    // TLS callbacks get (image base, DLL_PROCESS_ATTACH, NULL); the entry point then runs and
    // returning from it exits the process like BaseThreadInitThunk does
    std::vector<std::uint64_t> fns = callbacks;
    fns.push_back(entry ? base + entry : 0);
    start(env, fns, base, 1, 0);
}

void load_windows_shellcode(Emulator& emu, const std::vector<std::uint8_t>& code, std::uint64_t base) {
    if (code.empty()) throw LoadError("empty input");
    Memory& mem = emu.memory();
    mem.map(base, code.size(), kRead | kWrite | kExec);
    mem.poke(base, code.data(), code.size());
    WinEnv& env = attach_env(emu);
    env.build_process(base, (code.size() + 0xfff) & ~0xfffull);
    emu.begin_tracking();
    start(env, {base}, 0, 0, 0);
}

}  // namespace x64emu
