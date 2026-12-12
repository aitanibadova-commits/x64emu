#include "x64emu/loader.hpp"

#include <algorithm>
#include <cstring>

namespace x64emu {
namespace {

constexpr std::uint64_t kStackTop = 0x7ffffffff000ull;
constexpr std::uint64_t kStackSize = 8ull << 20;
constexpr std::uint64_t kPage = Memory::kPageSize;

std::uint64_t rd(const std::vector<std::uint8_t>& f, std::uint64_t off, unsigned n) {
    if (off > f.size() || f.size() - off < n) throw LoadError("truncated ELF file");
    std::uint64_t v = 0;
    for (unsigned i = 0; i < n; ++i) v |= std::uint64_t(f[off + i]) << (8 * i);
    return v;
}

std::uint64_t page_down(std::uint64_t v) { return v & ~(kPage - 1); }
std::uint64_t page_up(std::uint64_t v) { return (v + kPage - 1) & ~(kPage - 1); }

}  // namespace

bool is_elf(const std::vector<std::uint8_t>& f) {
    return f.size() >= 4 && f[0] == 0x7f && f[1] == 'E' && f[2] == 'L' && f[3] == 'F';
}

void load_raw(Emulator& emu, const std::vector<std::uint8_t>& code, const RawOptions& opt) {
    if (code.empty()) throw LoadError("empty input");
    Memory& m = emu.memory();
    m.map(opt.base, std::max<std::uint64_t>(code.size(), 1), opt.perm);
    m.poke(opt.base, code.data(), code.size());
    m.map(kStackTop - (1u << 20), 1u << 20, kRead | kWrite);
    Cpu& c = emu.cpu();
    c.rip = opt.base + opt.entry_offset;
    c.gpr[RSP] = kStackTop - 0x1000;
    emu.brk_start = emu.brk_end = page_up(opt.base + code.size()) + 0x100000;
    emu.begin_tracking();
}

void load_elf(Emulator& emu, const std::vector<std::uint8_t>& f, const std::vector<std::string>& argv,
              const std::vector<std::string>& envp) {
    if (!is_elf(f)) throw LoadError("not an ELF file");
    if (f.size() < 64 || f[4] != 2 || f[5] != 1) throw LoadError("only 64-bit little-endian ELF is supported");
    if (rd(f, 18, 2) != 62) throw LoadError("not an x86-64 executable");
    const auto type = rd(f, 16, 2);
    if (type != 2 && type != 3) throw LoadError("not an executable (ET_EXEC / ET_DYN)");
    const std::uint64_t phoff = rd(f, 32, 8), phentsize = rd(f, 54, 2), phnum = rd(f, 56, 2);
    if (phnum == 0 || phnum > 256 || phentsize < 56) throw LoadError("bad program header table");

    const std::uint64_t bias = type == 3 ? 0x555555554000ull : 0;   // static PIE load address
    Memory& m = emu.memory();
    std::uint64_t highest = 0, phdr_addr = 0, first_load = ~0ull;
    for (std::uint64_t i = 0; i < phnum; ++i) {
        const std::uint64_t o = phoff + i * phentsize;
        const auto p_type = rd(f, o, 4);
        if (p_type == 3) throw LoadError("dynamically linked (PT_INTERP): only static executables can be emulated");
        if (p_type == 6) phdr_addr = rd(f, o + 16, 8) + bias;
        if (p_type != 1) continue;   // PT_LOAD
        const auto flags = rd(f, o + 4, 4);
        const std::uint64_t off = rd(f, o + 8, 8), vaddr = rd(f, o + 16, 8) + bias;
        const std::uint64_t filesz = rd(f, o + 32, 8), memsz = rd(f, o + 40, 8);
        if (filesz > memsz || off > f.size() || f.size() - off < filesz) throw LoadError("PT_LOAD outside the file");
        if (memsz > (1ull << 30)) throw LoadError("PT_LOAD segment too large");
        const std::uint8_t perm = static_cast<std::uint8_t>(((flags & 4) ? kRead : 0) | ((flags & 2) ? kWrite : 0) | ((flags & 1) ? kExec : 0));
        // map writable first so the bytes can be copied, then apply the real permissions
        const std::uint64_t start = page_down(vaddr), end = page_up(vaddr + memsz);
        for (std::uint64_t a = start; a < end; a += kPage) {
            if (m.is_mapped(a)) m.protect(a, kPage, m.perm_at(a) | perm);   // segments sharing a page
            else m.map(a, kPage, perm);
        }
        if (filesz) m.poke(vaddr, f.data() + off, filesz);
        if (off == 0 && !phdr_addr) phdr_addr = vaddr + phoff;
        first_load = std::min(first_load, start);
        highest = std::max(highest, end);
    }
    if (highest == 0) throw LoadError("no loadable segments");

    emu.brk_start = emu.brk_end = page_up(highest);

    // Initial stack, as laid out by the Linux kernel:
    //   strings ... | auxv | NULL | envp... | NULL | argv... | argc  <- rsp (16-byte aligned)
    m.map(kStackTop - kStackSize, kStackSize, kRead | kWrite);
    std::uint64_t sp = kStackTop - 16;
    auto push_bytes = [&](const void* data, std::size_t n) {
        sp -= n;
        m.poke(sp, data, n);
        return sp;
    };
    std::vector<std::uint64_t> argv_ptrs, env_ptrs;
    for (const auto& s : argv) argv_ptrs.push_back(push_bytes(s.c_str(), s.size() + 1));
    for (const auto& s : envp) env_ptrs.push_back(push_bytes(s.c_str(), s.size() + 1));
    const char platform[] = "x86_64";
    const std::uint64_t platform_ptr = push_bytes(platform, sizeof platform);
    std::uint8_t random[16];
    for (int i = 0; i < 16; ++i) random[i] = static_cast<std::uint8_t>(0x5a ^ (i * 37));
    const std::uint64_t random_ptr = push_bytes(random, sizeof random);
    sp &= ~15ull;

    const std::uint64_t entry = rd(f, 24, 8) + bias;
    std::vector<std::uint64_t> words;
    words.push_back(argv_ptrs.size());
    words.insert(words.end(), argv_ptrs.begin(), argv_ptrs.end());
    words.push_back(0);
    words.insert(words.end(), env_ptrs.begin(), env_ptrs.end());
    words.push_back(0);
    const std::uint64_t auxv[][2] = {
        {3, phdr_addr},  {4, phentsize}, {5, phnum},    {6, kPage},    {7, 0},  {8, 0},  {9, entry},
        {11, 1000},      {12, 1000},     {13, 1000},    {14, 1000},    {15, platform_ptr},
        {16, 0x178bfbff},  // AT_HWCAP
        {17, 100},       {23, 0},        {25, random_ptr}, {31, argv_ptrs.empty() ? 0 : argv_ptrs[0]}, {0, 0},
    };
    for (const auto& kv : auxv) {
        words.push_back(kv[0]);
        words.push_back(kv[1]);
    }
    sp -= words.size() * 8;
    sp &= ~15ull;
    m.poke(sp, words.data(), words.size() * 8);

    Cpu& c = emu.cpu();
    c.gpr = {};
    c.gpr[RSP] = sp;
    c.rip = entry;
    (void)first_load;
    emu.begin_tracking();
}

}  // namespace x64emu
