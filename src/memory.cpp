#include "x64emu/memory.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace x64emu {

const char* fault_name(FaultKind k) {
    switch (k) {
        case FaultKind::Unmapped: return "access to unmapped memory";
        case FaultKind::Read: return "read from non-readable memory";
        case FaultKind::Write: return "write to non-writable memory";
        case FaultKind::Exec: return "execution of non-executable memory";
        case FaultKind::Limit: return "guest memory limit exceeded";
    }
    return "fault";
}

static std::string fault_text(std::uint64_t a, FaultKind k) {
    char buf[96];
    std::snprintf(buf, sizeof buf, "%s at 0x%llx", fault_name(k), static_cast<unsigned long long>(a));
    return buf;
}

Fault::Fault(std::uint64_t a, FaultKind k) : std::runtime_error(fault_text(a, k)), addr(a), kind(k) {}

Memory::Page* Memory::find(std::uint64_t addr) {
    return const_cast<Page*>(static_cast<const Memory*>(this)->find(addr));
}

const Memory::Page* Memory::find(std::uint64_t addr) const {
    const std::uint64_t key = addr / kPageSize;
    if (key == cache_key_) return cache_page_;
    auto it = pages_.find(key);
    const Page* p = it == pages_.end() ? nullptr : &it->second;
    cache_key_ = key;
    cache_page_ = p;
    return p;
}

void Memory::map(std::uint64_t addr, std::uint64_t size, std::uint8_t perm) {
    if (size == 0) return;
    const std::uint64_t first = addr / kPageSize;
    const std::uint64_t last = (addr + size - 1) / kPageSize;
    if (last < first) throw Fault(addr, FaultKind::Limit);
    std::uint64_t fresh = 0;
    for (std::uint64_t p = first; p <= last; ++p) fresh += pages_.count(p) ? 0 : 1;
    if ((pages_.size() + fresh) * kPageSize > max_bytes_) throw Fault(addr, FaultKind::Limit);
    for (std::uint64_t p = first; p <= last; ++p) {
        Page& pg = pages_[p];
        if (!pg.data) {
            pg.data = std::make_unique<std::uint8_t[]>(kPageSize);
            std::memset(pg.data.get(), 0, kPageSize);
        }
        pg.perm = perm;
    }
    cache_key_ = ~0ull;
}

void Memory::unmap(std::uint64_t addr, std::uint64_t size) {
    if (size == 0) return;
    const std::uint64_t first = addr / kPageSize, last = (addr + size - 1) / kPageSize;
    for (std::uint64_t p = first; p <= last && p >= first; ++p) pages_.erase(p);
    cache_key_ = ~0ull;
}

void Memory::protect(std::uint64_t addr, std::uint64_t size, std::uint8_t perm) {
    if (size == 0) return;
    const std::uint64_t first = addr / kPageSize, last = (addr + size - 1) / kPageSize;
    for (std::uint64_t p = first; p <= last && p >= first; ++p) {
        auto it = pages_.find(p);
        if (it == pages_.end()) throw Fault(p * kPageSize, FaultKind::Unmapped);
        it->second.perm = perm;
    }
}

bool Memory::range_mapped(std::uint64_t addr, std::uint64_t size) const {
    if (size == 0) return true;
    const std::uint64_t first = addr / kPageSize, last = (addr + size - 1) / kPageSize;
    if (last < first) return false;
    for (std::uint64_t p = first; p <= last; ++p)
        if (!pages_.count(p)) return false;
    return true;
}

std::uint8_t Memory::perm_at(std::uint64_t addr) const {
    const Page* p = find(addr);
    return p ? p->perm : 0;
}

template <typename Fn>
void Memory::for_each_chunk(std::uint64_t addr, std::size_t n, Fn&& fn) const {
    std::size_t done = 0;
    while (done < n) {
        const std::uint64_t a = addr + done;
        const std::size_t off = static_cast<std::size_t>(a % kPageSize);
        const std::size_t len = std::min<std::size_t>(n - done, kPageSize - off);
        fn(a, off, len, done);
        done += len;
    }
}

void Memory::read(std::uint64_t addr, void* out, std::size_t n) const {
    auto* dst = static_cast<std::uint8_t*>(out);
    for_each_chunk(addr, n, [&](std::uint64_t a, std::size_t off, std::size_t len, std::size_t done) {
        const Page* p = find(a);
        if (!p) throw Fault(a, FaultKind::Unmapped);
        if (!(p->perm & kRead)) throw Fault(a, FaultKind::Read);
        std::memcpy(dst + done, p->data.get() + off, len);
    });
}

void Memory::write(std::uint64_t addr, const void* in, std::size_t n) {
    // check every page first so that a faulting write changes nothing
    for_each_chunk(addr, n, [&](std::uint64_t a, std::size_t, std::size_t, std::size_t) {
        const Page* p = find(a);
        if (!p) throw Fault(a, FaultKind::Unmapped);
        if (!(p->perm & kWrite)) throw Fault(a, FaultKind::Write);
    });
    const auto* src = static_cast<const std::uint8_t*>(in);
    for_each_chunk(addr, n, [&](std::uint64_t a, std::size_t off, std::size_t len, std::size_t done) {
        std::memcpy(find(a)->data.get() + off, src + done, len);
    });
    if (on_write) on_write(addr, n);
}

std::size_t Memory::fetch(std::uint64_t addr, std::uint8_t* out, std::size_t n) const {
    std::size_t got = 0;
    while (got < n) {
        const std::uint64_t a = addr + got;
        const Page* p = find(a);
        if (!p || !(p->perm & kExec)) {
            if (got == 0) throw Fault(a, p ? FaultKind::Exec : FaultKind::Unmapped);
            break;
        }
        const std::size_t off = static_cast<std::size_t>(a % kPageSize);
        const std::size_t len = std::min<std::size_t>(n - got, kPageSize - off);
        std::memcpy(out + got, p->data.get() + off, len);
        got += len;
    }
    return got;
}

void Memory::poke(std::uint64_t addr, const void* in, std::size_t n) {
    const auto* src = static_cast<const std::uint8_t*>(in);
    for_each_chunk(addr, n, [&](std::uint64_t a, std::size_t off, std::size_t len, std::size_t done) {
        Page* p = find(a);
        if (!p) throw Fault(a, FaultKind::Unmapped);
        std::memcpy(p->data.get() + off, src + done, len);
    });
}

void Memory::peek(std::uint64_t addr, void* out, std::size_t n) const {
    auto* dst = static_cast<std::uint8_t*>(out);
    for_each_chunk(addr, n, [&](std::uint64_t a, std::size_t off, std::size_t len, std::size_t done) {
        const Page* p = find(a);
        if (!p) throw Fault(a, FaultKind::Unmapped);
        std::memcpy(dst + done, p->data.get() + off, len);
    });
}

std::string Memory::read_cstring(std::uint64_t addr, std::size_t max) const {
    std::string s;
    for (std::size_t i = 0; i < max; ++i) {
        const Page* p = find(addr + i);
        if (!p) break;
        char c = static_cast<char>(p->data[(addr + i) % kPageSize]);
        if (!c) break;
        s.push_back(c);
    }
    return s;
}

std::vector<std::uint8_t> Memory::read_bytes(std::uint64_t addr, std::size_t n) const {
    std::vector<std::uint8_t> v;
    v.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        const Page* p = find(addr + i);
        if (!p) break;
        v.push_back(p->data[(addr + i) % kPageSize]);
    }
    return v;
}

std::uint64_t Memory::find_free(std::uint64_t size, std::uint64_t hint) const {
    const std::uint64_t pages = (size + kPageSize - 1) / kPageSize;
    std::uint64_t start = (hint + kPageSize - 1) / kPageSize;
    for (int tries = 0; tries < 100000; ++tries) {
        auto it = pages_.lower_bound(start);
        if (it == pages_.end() || it->first >= start + pages) return start * kPageSize;
        start = it->first + 1;
    }
    throw Fault(hint, FaultKind::Limit);
}

std::vector<Region> Memory::regions() const {
    std::vector<Region> out;
    for (const auto& [num, pg] : pages_) {
        const std::uint64_t a = num * kPageSize;
        if (!out.empty() && out.back().end == a && out.back().perm == pg.perm) out.back().end = a + kPageSize;
        else out.push_back({a, a + kPageSize, pg.perm});
    }
    return out;
}

}  // namespace x64emu
