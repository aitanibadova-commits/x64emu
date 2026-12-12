// Minimal test framework: TEST registers a function, CHECK / CHECK_EQ record failures.
#pragma once
#include <cstdio>
#include <functional>
#include <sstream>
#include <string>
#include <vector>

namespace x64emu_test {
struct Case { const char* name; std::function<void()> fn; };
inline std::vector<Case>& registry() { static std::vector<Case> r; return r; }
inline int& failures() { static int f = 0; return f; }
struct Registrar { Registrar(const char* n, std::function<void()> f) { registry().push_back({n, std::move(f)}); } };

inline int run_all() {
    int failed_cases = 0;
    for (auto& c : registry()) {
        int before = failures();
        c.fn();
        bool ok = failures() == before;
        if (!ok) ++failed_cases;
        std::printf("[%s] %s\n", ok ? " ok " : "FAIL", c.name);
    }
    std::printf("\n%zu tests, %d failed\n", registry().size(), failed_cases);
    return failed_cases ? 1 : 0;
}
}  // namespace x64emu_test

#define XEMU_CAT2(a, b) a##b
#define XEMU_CAT(a, b) XEMU_CAT2(a, b)
#define TEST(name)                                                                              \
    static void name();                                                                         \
    static x64emu_test::Registrar XEMU_CAT(reg_, name)(#name, name);                              \
    static void name()
#define CHECK(cond)                                                                             \
    do {                                                                                        \
        if (!(cond)) {                                                                          \
            std::printf("  %s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #cond);               \
            ++x64emu_test::failures();                                                          \
        }                                                                                       \
    } while (0)
#define CHECK_EQ(a, b)                                                                          \
    do {                                                                                        \
        auto _va = (a);                                                                         \
        auto _vb = (b);                                                                         \
        if (!(_va == _vb)) {                                                                    \
            std::ostringstream _os;                                                             \
            _os << _va << " != " << _vb;                                                        \
            std::printf("  %s:%d: CHECK_EQ(%s, %s) failed: %s\n", __FILE__, __LINE__, #a, #b,    \
                        _os.str().c_str());                                                     \
            ++x64emu_test::failures();                                                          \
        }                                                                                       \
    } while (0)
