#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace x64emu {

enum Perm : std::uint8_t { kRead = 1, kWrite = 2, kExec = 4 };

enum class FaultKind { Unmapped, Read, Write, Exec, Limit };

const char* fault_name(FaultKind k);

// A guest memory access that the page permissions do not allow (#PF in a real CPU).
struct Fault : std::runtime_error {
    std::uint64_t addr;
    FaultKind kind;
    Fault(std::uint64_t a, FaultKind k);
};

struct Region {
    std::uint64_t start, end;
    std::uint8_t perm;
};

// Sparse paged guest memory with R/W/X permissions. Nothing here touches host memory outside
// the page buffers it owns: guest pointers are plain 64-bit numbers.
class Memory {
public:
    static constexpr std::uint64_t kPageSize = 4096;

    explicit Memory(std::size_t max_bytes = 512ull << 20) : max_bytes_(max_bytes) {}

    void map(std::uint64_t addr, std::uint64_t size, std::uint8_t perm);   // rounds to pages
    void unmap(std::uint64_t addr, std::uint64_t size);
    void protect(std::uint64_t addr, std::uint64_t size, std::uint8_t perm);
    bool is_mapped(std::uint64_t addr) const { return find(addr) != nullptr; }
    bool range_mapped(std::uint64_t addr, std::uint64_t size) const;
    std::uint8_t perm_at(std::uint64_t addr) const;

    // Guest accesses: checked against permissions, may throw Fault.
    void read(std::uint64_t addr, void* out, std::size_t n) const;
    void write(std::uint64_t addr, const void* in, std::size_t n);
    // Instruction fetch: needs X on the first byte; stops early at a non-executable page.
    std::size_t fetch(std::uint64_t addr, std::uint8_t* out, std::size_t n) const;

    // Loader / debugger accesses: ignore permissions, throw only on unmapped memory.
    void poke(std::uint64_t addr, const void* in, std::size_t n);
    void peek(std::uint64_t addr, void* out, std::size_t n) const;
    std::string read_cstring(std::uint64_t addr, std::size_t max = 4096) const;   // best effort
    std::vector<std::uint8_t> read_bytes(std::uint64_t addr, std::size_t n) const;   // best effort

    // Lowest free page-aligned range of `size` bytes at or above `hint`.
    std::uint64_t find_free(std::uint64_t size, std::uint64_t hint) const;
    std::vector<Region> regions() const;   // merged runs of pages with equal permissions
    std::size_t mapped_bytes() const { return pages_.size() * kPageSize; }

    // Called after every successful guest write (used for self-modifying-code tracking).
    std::function<void(std::uint64_t addr, std::size_t n)> on_write;

private:
    struct Page {
        std::unique_ptr<std::uint8_t[]> data;
        std::uint8_t perm = 0;
    };
    Page* find(std::uint64_t addr);
    const Page* find(std::uint64_t addr) const;
    template <typename Fn>
    void for_each_chunk(std::uint64_t addr, std::size_t n, Fn&& fn) const;

    std::map<std::uint64_t, Page> pages_;   // key: page number
    std::size_t max_bytes_;
    mutable std::uint64_t cache_key_ = ~0ull;
    mutable const Page* cache_page_ = nullptr;
};

}  // namespace x64emu
