// Instruction semantics. Each guest instruction is decoded with x64dis and interpreted here;
// nothing is ever executed natively.
#include "x64emu/emulator.hpp"

#include <bit>
#include <cstring>
#include <unordered_map>

namespace x64emu {

using x64dis::Instruction;
using x64dis::OpKind;
using x64dis::Operand;
using x64dis::Reg;
using x64dis::RegClass;

const char* stop_name(StopReason r) {
    switch (r) {
        case StopReason::Running: return "running";
        case StopReason::Exit: return "exit";
        case StopReason::Halt: return "hlt";
        case StopReason::Breakpoint: return "breakpoint (int3)";
        case StopReason::Fault: return "fault";
        case StopReason::InvalidInstruction: return "invalid instruction";
        case StopReason::Unsupported: return "unsupported instruction";
        case StopReason::InstructionLimit: return "instruction limit reached";
    }
    return "?";
}

namespace {

// Thrown by semantics to stop the guest (divide error, unsupported operation...).
struct GuestStop {
    StopReason reason;
    std::string detail;
};

constexpr std::uint64_t mask_of(int size) { return size >= 8 ? ~0ull : (1ull << (8 * size)) - 1; }
constexpr std::uint64_t sign_of(int size) { return 1ull << (8 * size - 1); }
constexpr std::int64_t sext(std::uint64_t v, int size) {
    return size >= 8 ? static_cast<std::int64_t>(v) : static_cast<std::int64_t>(v << (64 - 8 * size)) >> (64 - 8 * size);
}
inline bool parity(std::uint64_t v) { return (std::popcount(static_cast<unsigned>(v & 0xff)) & 1) == 0; }

enum class Op : std::uint16_t {
    Unknown, FpuStoreCw, FpuStoreSw,
    Mov, Movabs, Movzx, Movsx, Movsxd, Lea, Xchg, Push, Pop, Leave, Bswap,
    Add, Adc, Sub, Sbb, And, Or, Xor, Cmp, Test, Inc, Dec, Neg, Not,
    Mul, Imul, Div, Idiv,
    Shl, Shr, Sar, Rol, Ror, Rcl, Rcr, Shld, Shrd,
    Bt, Bts, Btr, Btc, Bsf, Bsr, Tzcnt, Lzcnt, Popcnt,
    Xadd, Cmpxchg,
    Cbw, Cwde, Cdqe, Cwd, Cdq, Cqo,
    Jmp, Jcc, Call, Ret, Loop, Loope, Loopne, Jrcxz, Jecxz,
    Cmov, Set,
    Movs, Stos, Lods, Scas, Cmps,
    Clc, Stc, Cmc, Cld, Std, Lahf, Sahf, Pushf, Popf,
    Nop, Syscall, Int, Int3, Hlt, Ud, Cpuid, Rdtsc, Xgetbv,
    // SSE subset
    MovdqX, MovQ, MovD, Pxor, Por, Pand, Pandn, PaddB, PaddW, PaddD, PaddQ, PsubB, PsubW, PsubD, PsubQ,
    PcmpeqB, PcmpeqW, PcmpeqD, Pmovmskb, Pshufd, Punpcklqdq,
};

struct Decoded {
    Op op;
    int cond;   // condition code for jcc / cmovcc / setcc, element size for string ops
};

const std::unordered_map<std::string_view, Decoded>& op_table() {
    static const auto table = [] {
        std::unordered_map<std::string_view, Decoded> t = {
            {"mov", {Op::Mov, 0}}, {"movabs", {Op::Movabs, 0}}, {"movzx", {Op::Movzx, 0}}, {"movsx", {Op::Movsx, 0}},
            {"movsxd", {Op::Movsxd, 0}}, {"lea", {Op::Lea, 0}}, {"xchg", {Op::Xchg, 0}}, {"push", {Op::Push, 0}},
            {"pop", {Op::Pop, 0}}, {"leave", {Op::Leave, 0}}, {"bswap", {Op::Bswap, 0}},
            {"add", {Op::Add, 0}}, {"adc", {Op::Adc, 0}}, {"sub", {Op::Sub, 0}}, {"sbb", {Op::Sbb, 0}},
            {"and", {Op::And, 0}}, {"or", {Op::Or, 0}}, {"xor", {Op::Xor, 0}}, {"cmp", {Op::Cmp, 0}},
            {"test", {Op::Test, 0}}, {"inc", {Op::Inc, 0}}, {"dec", {Op::Dec, 0}}, {"neg", {Op::Neg, 0}},
            {"not", {Op::Not, 0}}, {"mul", {Op::Mul, 0}}, {"imul", {Op::Imul, 0}}, {"div", {Op::Div, 0}},
            {"idiv", {Op::Idiv, 0}}, {"shl", {Op::Shl, 0}}, {"sal", {Op::Shl, 0}}, {"shr", {Op::Shr, 0}},
            {"sar", {Op::Sar, 0}}, {"rol", {Op::Rol, 0}}, {"ror", {Op::Ror, 0}}, {"rcl", {Op::Rcl, 0}},
            {"rcr", {Op::Rcr, 0}}, {"shld", {Op::Shld, 0}}, {"shrd", {Op::Shrd, 0}},
            {"bt", {Op::Bt, 0}}, {"bts", {Op::Bts, 0}}, {"btr", {Op::Btr, 0}}, {"btc", {Op::Btc, 0}},
            {"bsf", {Op::Bsf, 0}}, {"bsr", {Op::Bsr, 0}}, {"tzcnt", {Op::Tzcnt, 0}}, {"lzcnt", {Op::Lzcnt, 0}},
            {"popcnt", {Op::Popcnt, 0}}, {"xadd", {Op::Xadd, 0}}, {"cmpxchg", {Op::Cmpxchg, 0}},
            {"cbw", {Op::Cbw, 0}}, {"cwde", {Op::Cwde, 0}}, {"cdqe", {Op::Cdqe, 0}}, {"cwd", {Op::Cwd, 0}},
            {"cdq", {Op::Cdq, 0}}, {"cqo", {Op::Cqo, 0}},
            {"jmp", {Op::Jmp, 0}}, {"call", {Op::Call, 0}}, {"ret", {Op::Ret, 0}}, {"loop", {Op::Loop, 0}},
            {"loope", {Op::Loope, 0}}, {"loopne", {Op::Loopne, 0}}, {"jrcxz", {Op::Jrcxz, 0}}, {"jecxz", {Op::Jecxz, 0}},
            {"movsb", {Op::Movs, 1}}, {"movsw", {Op::Movs, 2}}, {"movsd", {Op::Movs, 4}}, {"movsq", {Op::Movs, 8}},
            {"stosb", {Op::Stos, 1}}, {"stosw", {Op::Stos, 2}}, {"stosd", {Op::Stos, 4}}, {"stosq", {Op::Stos, 8}},
            {"lodsb", {Op::Lods, 1}}, {"lodsw", {Op::Lods, 2}}, {"lodsd", {Op::Lods, 4}}, {"lodsq", {Op::Lods, 8}},
            {"scasb", {Op::Scas, 1}}, {"scasw", {Op::Scas, 2}}, {"scasd", {Op::Scas, 4}}, {"scasq", {Op::Scas, 8}},
            {"cmpsb", {Op::Cmps, 1}}, {"cmpsw", {Op::Cmps, 2}}, {"cmpsd", {Op::Cmps, 4}}, {"cmpsq", {Op::Cmps, 8}},
            {"clc", {Op::Clc, 0}}, {"stc", {Op::Stc, 0}}, {"cmc", {Op::Cmc, 0}}, {"cld", {Op::Cld, 0}},
            {"std", {Op::Std, 0}}, {"lahf", {Op::Lahf, 0}}, {"sahf", {Op::Sahf, 0}}, {"pushf", {Op::Pushf, 0}},
            {"popf", {Op::Popf, 0}}, {"nop", {Op::Nop, 0}}, {"endbr64", {Op::Nop, 0}}, {"endbr32", {Op::Nop, 0}},
            {"pause", {Op::Nop, 0}}, {"lfence", {Op::Nop, 0}}, {"mfence", {Op::Nop, 0}}, {"sfence", {Op::Nop, 0}},
            {"prefetchnta", {Op::Nop, 0}}, {"prefetcht0", {Op::Nop, 0}}, {"prefetcht1", {Op::Nop, 0}},
            {"prefetcht2", {Op::Nop, 0}}, {"prefetchw", {Op::Nop, 0}}, {"fwait", {Op::Nop, 0}}, {"fninit", {Op::Nop, 0}}, {"fnclex", {Op::Nop, 0}}, {"fldcw", {Op::Nop, 0}},
            {"fnstcw", {Op::FpuStoreCw, 0}}, {"fstcw", {Op::FpuStoreCw, 0}}, {"fnstsw", {Op::FpuStoreSw, 0}}, {"fstsw", {Op::FpuStoreSw, 0}},
            {"syscall", {Op::Syscall, 0}}, {"int", {Op::Int, 0}}, {"int3", {Op::Int3, 0}}, {"hlt", {Op::Hlt, 0}},
            {"ud2", {Op::Ud, 0}}, {"ud0", {Op::Ud, 0}}, {"ud1", {Op::Ud, 0}}, {"cpuid", {Op::Cpuid, 0}},
            {"rdtsc", {Op::Rdtsc, 0}}, {"xgetbv", {Op::Xgetbv, 0}},
            {"movdqa", {Op::MovdqX, 0}}, {"movdqu", {Op::MovdqX, 0}}, {"movaps", {Op::MovdqX, 0}}, {"movups", {Op::MovdqX, 0}},
            {"movapd", {Op::MovdqX, 0}}, {"movupd", {Op::MovdqX, 0}}, {"movq", {Op::MovQ, 0}}, {"movd", {Op::MovD, 0}},
            {"pxor", {Op::Pxor, 0}}, {"xorps", {Op::Pxor, 0}}, {"xorpd", {Op::Pxor, 0}}, {"por", {Op::Por, 0}},
            {"orps", {Op::Por, 0}}, {"pand", {Op::Pand, 0}}, {"andps", {Op::Pand, 0}}, {"pandn", {Op::Pandn, 0}},
            {"paddb", {Op::PaddB, 0}}, {"paddw", {Op::PaddW, 0}}, {"paddd", {Op::PaddD, 0}}, {"paddq", {Op::PaddQ, 0}},
            {"psubb", {Op::PsubB, 0}}, {"psubw", {Op::PsubW, 0}}, {"psubd", {Op::PsubD, 0}}, {"psubq", {Op::PsubQ, 0}},
            {"pcmpeqb", {Op::PcmpeqB, 0}}, {"pcmpeqw", {Op::PcmpeqW, 0}}, {"pcmpeqd", {Op::PcmpeqD, 0}},
            {"pmovmskb", {Op::Pmovmskb, 0}}, {"pshufd", {Op::Pshufd, 0}}, {"punpcklqdq", {Op::Punpcklqdq, 0}},
        };
        static constexpr const char* kCc[16] = {"o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g"};
        static std::vector<std::string> names;   // stable storage for the generated keys
        names.reserve(48);
        for (int c = 0; c < 16; ++c) {
            names.push_back(std::string("j") + kCc[c]);
            t[names.back()] = {Op::Jcc, c};
            names.push_back(std::string("cmov") + kCc[c]);
            t[names.back()] = {Op::Cmov, c};
            names.push_back(std::string("set") + kCc[c]);
            t[names.back()] = {Op::Set, c};
        }
        return t;
    }();
    return table;
}

}  // namespace

// ------------------------------------------------------------------------------------------
// Execution context for one instruction
// ------------------------------------------------------------------------------------------
struct Exec {
    Emulator& e;
    Cpu& c;
    const Instruction& in;

    // --- flags ------------------------------------------------------------------------------
    bool flag(std::uint64_t f) const { return c.rflags & f; }
    void set_flag(std::uint64_t f, bool v) { c.rflags = v ? (c.rflags | f) : (c.rflags & ~f); }

    bool cond(int cc) const {
        bool r = false;
        switch (cc >> 1) {
            case 0: r = flag(OF); break;
            case 1: r = flag(CF); break;
            case 2: r = flag(ZF); break;
            case 3: r = flag(CF) || flag(ZF); break;
            case 4: r = flag(SF); break;
            case 5: r = flag(PF); break;
            case 6: r = flag(SF) != flag(OF); break;
            case 7: r = flag(ZF) || (flag(SF) != flag(OF)); break;
        }
        return (cc & 1) ? !r : r;
    }

    void szp(std::uint64_t r, int size) {
        r &= mask_of(size);
        set_flag(ZF, r == 0);
        set_flag(SF, r & sign_of(size));
        set_flag(PF, parity(r));
    }

    std::uint64_t add_flags(std::uint64_t a, std::uint64_t b, bool carry, int size, bool set_cf = true) {
        const std::uint64_t m = mask_of(size);
        a &= m;
        b &= m;
        const unsigned __int128 wide = static_cast<unsigned __int128>(a) + b + (carry ? 1 : 0);
        const std::uint64_t r = static_cast<std::uint64_t>(wide) & m;
        if (set_cf) set_flag(CF, size >= 8 ? (wide >> 64) != 0 : (static_cast<std::uint64_t>(wide) >> (8 * size)) != 0);
        set_flag(OF, ((a ^ r) & (b ^ r)) & sign_of(size));
        set_flag(AF, (a ^ b ^ r) & 0x10);
        szp(r, size);
        return r;
    }

    std::uint64_t sub_flags(std::uint64_t a, std::uint64_t b, bool borrow, int size, bool set_cf = true) {
        const std::uint64_t m = mask_of(size);
        a &= m;
        b &= m;
        const std::uint64_t r = (a - b - (borrow ? 1 : 0)) & m;
        if (set_cf) set_flag(CF, static_cast<unsigned __int128>(a) < static_cast<unsigned __int128>(b) + (borrow ? 1 : 0));
        set_flag(OF, ((a ^ b) & (a ^ r)) & sign_of(size));
        set_flag(AF, (a ^ b ^ r) & 0x10);
        szp(r, size);
        return r;
    }

    std::uint64_t logic_flags(std::uint64_t r, int size) {
        set_flag(CF, false);
        set_flag(OF, false);
        set_flag(AF, false);
        szp(r, size);
        return r & mask_of(size);
    }

    // --- registers ---------------------------------------------------------------------------
    std::uint64_t reg(Reg r) const {
        switch (r.cls) {
            case RegClass::Gpr64: return c.gpr[r.num];
            case RegClass::Gpr32: return c.gpr[r.num] & 0xffffffffull;
            case RegClass::Gpr16: return c.gpr[r.num] & 0xffff;
            case RegClass::Gpr8: return c.gpr[r.num] & 0xff;
            case RegClass::Gpr8High: return (c.gpr[r.num] >> 8) & 0xff;
            case RegClass::Rip: return c.rip;
            case RegClass::Seg: return 0;
            default: throw GuestStop{StopReason::Unsupported, "register class"};
        }
    }

    void set_reg(Reg r, std::uint64_t v) {
        std::uint64_t& g = c.gpr[r.num & 15];
        switch (r.cls) {
            case RegClass::Gpr64: g = v; break;
            case RegClass::Gpr32: g = v & 0xffffffffull; break;   // 32-bit writes zero-extend
            case RegClass::Gpr16: g = (g & ~0xffffull) | (v & 0xffff); break;
            case RegClass::Gpr8: g = (g & ~0xffull) | (v & 0xff); break;
            case RegClass::Gpr8High: g = (g & ~0xff00ull) | ((v & 0xff) << 8); break;
            case RegClass::Seg: break;   // segment loads are ignored in 64-bit mode
            default: throw GuestStop{StopReason::Unsupported, "register class"};
        }
    }

    static int reg_size(Reg r) {
        switch (r.cls) {
            case RegClass::Gpr64: return 8;
            case RegClass::Gpr32: return 4;
            case RegClass::Gpr16: return 2;
            case RegClass::Gpr8: case RegClass::Gpr8High: return 1;
            default: return 8;
        }
    }

    // --- memory ---------------------------------------------------------------------------------
    std::uint64_t ea(const Operand& o) const {
        const auto& m = o.mem;
        std::uint64_t a = 0;
        if (m.base.cls == RegClass::Rip || m.base.cls == RegClass::Eip) {
            a = o.target;
        } else {
            if (m.base.valid()) a += reg(m.base);
            if (m.index.valid()) a += reg(m.index) * m.scale;
            a += static_cast<std::uint64_t>(m.disp);
        }
        if (in.addrsize) a &= 0xffffffffull;
        if (m.seg.valid()) {
            if (m.seg.num == 4) a += c.fs_base;
            if (m.seg.num == 5) a += c.gs_base;
        }
        return a;
    }

    std::uint64_t load(std::uint64_t addr, int size) const {
        std::uint64_t v = 0;
        e.mem_.read(addr, &v, static_cast<std::size_t>(size));
        return v;
    }
    void store(std::uint64_t addr, std::uint64_t v, int size) { e.mem_.write(addr, &v, static_cast<std::size_t>(size)); }

    // --- operands ---------------------------------------------------------------------------
    int size(int i) const {
        const Operand& o = in.ops[i];
        if (o.kind == OpKind::Reg) return reg_size(o.reg);
        return o.size ? o.size : 8;
    }

    std::uint64_t get(int i, int sz = 0) const {
        const Operand& o = in.ops[i];
        if (!sz) sz = size(i);
        switch (o.kind) {
            case OpKind::Reg: return reg(o.reg);
            case OpKind::Mem: return load(ea(o), sz);
            case OpKind::Imm: return static_cast<std::uint64_t>(o.imm) & mask_of(sz);
            case OpKind::Rel: return o.target;
            default: return 0;
        }
    }

    void put(int i, std::uint64_t v) {
        const Operand& o = in.ops[i];
        if (o.kind == OpKind::Reg) set_reg(o.reg, v);
        else if (o.kind == OpKind::Mem) store(ea(o), v, size(i));
        else throw GuestStop{StopReason::Unsupported, "write to immediate"};
    }

    void push(std::uint64_t v, int sz = 8) {
        c.gpr[RSP] -= static_cast<std::uint64_t>(sz);
        store(c.gpr[RSP], v, sz);
    }
    std::uint64_t pop(int sz = 8) {
        std::uint64_t v = load(c.gpr[RSP], sz);
        c.gpr[RSP] += static_cast<std::uint64_t>(sz);
        return v;
    }

    // --- xmm --------------------------------------------------------------------------------------
    using V128 = std::array<std::uint8_t, 16>;
    bool is_xmm(int i) const { return in.ops[i].kind == OpKind::Reg && in.ops[i].reg.cls == RegClass::Xmm; }
    V128 vget(int i) const {
        V128 v{};
        if (is_xmm(i)) return c.xmm[in.ops[i].reg.num & 15];
        if (in.ops[i].kind == OpKind::Mem) e.mem_.read(ea(in.ops[i]), v.data(), 16);
        else throw GuestStop{StopReason::Unsupported, "vector operand"};
        return v;
    }
    void vput(int i, const V128& v) {
        if (is_xmm(i)) c.xmm[in.ops[i].reg.num & 15] = v;
        else if (in.ops[i].kind == OpKind::Mem) e.mem_.write(ea(in.ops[i]), v.data(), 16);
        else throw GuestStop{StopReason::Unsupported, "vector operand"};
    }
    template <typename T, typename F>
    void lanes(F f) {
        V128 a = vget(0), b = vget(1), r{};
        for (std::size_t k = 0; k < 16 / sizeof(T); ++k) {
            T x, y;
            std::memcpy(&x, a.data() + k * sizeof(T), sizeof(T));
            std::memcpy(&y, b.data() + k * sizeof(T), sizeof(T));
            T z = f(x, y);
            std::memcpy(r.data() + k * sizeof(T), &z, sizeof(T));
        }
        vput(0, r);
    }

    // --- shifts and rotates ------------------------------------------------------------------
    void shift(Op op) {
        const int sz = size(0);
        const int bits = 8 * sz;
        const std::uint64_t count_mask = sz == 8 ? 0x3f : 0x1f;
        const unsigned n = static_cast<unsigned>(get(1, 1) & count_mask);
        if (n == 0) {   // flags unaffected, but a 32-bit destination is still written (zero-extended)
            if (sz == 4 && in.ops[0].kind == OpKind::Reg) put(0, get(0));
            return;
        }
        const std::uint64_t m = mask_of(sz);
        const std::uint64_t a = get(0) & m;
        std::uint64_t r = 0;
        switch (op) {
            case Op::Shl: {
                const unsigned __int128 wide = static_cast<unsigned __int128>(a) << n;
                r = static_cast<std::uint64_t>(wide) & m;
                set_flag(CF, n <= static_cast<unsigned>(bits) ? ((a >> (bits - n)) & 1) : 0);
                set_flag(OF, ((r & sign_of(sz)) != 0) != flag(CF));
                szp(r, sz);
                set_flag(AF, false);
                break;
            }
            case Op::Shr:
                r = n >= static_cast<unsigned>(bits) ? 0 : a >> n;
                set_flag(CF, n <= static_cast<unsigned>(bits) ? ((a >> (n - 1)) & 1) : 0);
                set_flag(OF, a & sign_of(sz));
                szp(r, sz);
                set_flag(AF, false);
                break;
            case Op::Sar: {
                const std::int64_t s = sext(a, sz);
                const unsigned k = n >= static_cast<unsigned>(bits) ? static_cast<unsigned>(bits) - 1 : n;
                r = static_cast<std::uint64_t>(s >> k) & m;
                set_flag(CF, (static_cast<std::uint64_t>(s >> (n >= static_cast<unsigned>(bits) ? bits - 1 : static_cast<int>(n) - 1))) & 1);
                set_flag(OF, false);
                szp(r, sz);
                set_flag(AF, false);
                break;
            }
            case Op::Rol: {
                const unsigned k = n % static_cast<unsigned>(bits);
                r = k ? ((a << k) | (a >> (bits - k))) & m : a;
                set_flag(CF, r & 1);
                set_flag(OF, ((r & sign_of(sz)) != 0) != flag(CF));
                break;
            }
            case Op::Ror: {
                const unsigned k = n % static_cast<unsigned>(bits);
                r = k ? ((a >> k) | (a << (bits - k))) & m : a;
                set_flag(CF, r & sign_of(sz));
                set_flag(OF, ((r >> (bits - 1)) ^ (r >> (bits - 2))) & 1);
                break;
            }
            case Op::Rcl: case Op::Rcr: {
                // rotate through carry, one bit at a time over bits+1 positions
                const unsigned k = n % static_cast<unsigned>(bits + 1);
                bool cf = flag(CF);
                r = a;
                for (unsigned s = 0; s < k; ++s) {
                    if (op == Op::Rcl) {
                        bool out = r & sign_of(sz);
                        r = ((r << 1) | (cf ? 1 : 0)) & m;
                        cf = out;
                    } else {
                        bool out = r & 1;
                        r = (r >> 1) | (cf ? sign_of(sz) : 0);
                        cf = out;
                    }
                }
                set_flag(CF, cf);
                if (op == Op::Rcl) set_flag(OF, ((r & sign_of(sz)) != 0) != cf);
                else set_flag(OF, ((r >> (bits - 1)) ^ (r >> (bits - 2))) & 1);
                break;
            }
            default: break;
        }
        put(0, r);
    }

    void double_shift(bool left) {
        const int sz = size(0);
        const int bits = 8 * sz;
        const unsigned n = static_cast<unsigned>(get(2, 1) & (sz == 8 ? 0x3f : 0x1f));
        if (n == 0) {
            if (sz == 4 && in.ops[0].kind == OpKind::Reg) put(0, get(0));
            return;
        }
        const std::uint64_t m = mask_of(sz), a = get(0) & m, b = get(1) & m;
        if (n > static_cast<unsigned>(bits)) throw GuestStop{StopReason::Unsupported, "shld/shrd count larger than operand"};
        std::uint64_t r;
        if (left) {
            r = n == static_cast<unsigned>(bits) ? b : ((a << n) | (b >> (bits - n))) & m;
            set_flag(CF, (a >> (bits - n)) & 1);
        } else {
            r = n == static_cast<unsigned>(bits) ? b : ((a >> n) | (b << (bits - n))) & m;
            set_flag(CF, (a >> (n - 1)) & 1);
        }
        set_flag(OF, ((a ^ r) & sign_of(sz)) != 0);
        szp(r, sz);
        put(0, r);
    }

    // --- bit tests ------------------------------------------------------------------------------
    void bit_op(Op op) {
        const int sz = size(0);
        std::uint64_t bit = get(1, in.ops[1].kind == OpKind::Imm ? 1 : sz);
        if (in.ops[0].kind == OpKind::Mem && in.ops[1].kind == OpKind::Reg) {
            // register bit offsets address memory beyond the operand (signed, in bytes)
            const std::int64_t off = sext(bit, sz);
            const std::uint64_t addr = ea(in.ops[0]) + static_cast<std::uint64_t>(off >> 3);
            const unsigned b = static_cast<unsigned>(off & 7);
            std::uint64_t byte = load(addr, 1);
            set_flag(CF, (byte >> b) & 1);
            if (op == Op::Bts) byte |= 1u << b;
            if (op == Op::Btr) byte &= ~(1u << b);
            if (op == Op::Btc) byte ^= 1u << b;
            if (op != Op::Bt) store(addr, byte, 1);
            return;
        }
        bit &= static_cast<std::uint64_t>(8 * sz - 1);
        std::uint64_t v = get(0);
        set_flag(CF, (v >> bit) & 1);
        if (op == Op::Bts) v |= 1ull << bit;
        if (op == Op::Btr) v &= ~(1ull << bit);
        if (op == Op::Btc) v ^= 1ull << bit;
        if (op != Op::Bt) put(0, v);
    }

    // --- string instructions -------------------------------------------------------------------
    void string_op(Op op, int sz) {
        const bool rep = in.rep || in.repne;
        const std::int64_t step = flag(DF) ? -sz : sz;
        std::uint64_t guard = 0;
        auto& rcx = c.gpr[RCX];
        while (!rep || rcx != 0) {
            if (++guard > 1ull << 32) throw GuestStop{StopReason::InstructionLimit, "rep count"};
            bool stop_on_flags = false;
            switch (op) {
                case Op::Movs: store(c.gpr[RDI], load(c.gpr[RSI], sz), sz); c.gpr[RSI] += static_cast<std::uint64_t>(step); c.gpr[RDI] += static_cast<std::uint64_t>(step); break;
                case Op::Stos: store(c.gpr[RDI], c.gpr[RAX] & mask_of(sz), sz); c.gpr[RDI] += static_cast<std::uint64_t>(step); break;
                case Op::Lods: set_reg({sz == 8 ? RegClass::Gpr64 : sz == 4 ? RegClass::Gpr32 : sz == 2 ? RegClass::Gpr16 : RegClass::Gpr8, 0}, load(c.gpr[RSI], sz)); c.gpr[RSI] += static_cast<std::uint64_t>(step); break;
                case Op::Scas: sub_flags(c.gpr[RAX], load(c.gpr[RDI], sz), false, sz); c.gpr[RDI] += static_cast<std::uint64_t>(step); stop_on_flags = true; break;
                case Op::Cmps: sub_flags(load(c.gpr[RSI], sz), load(c.gpr[RDI], sz), false, sz); c.gpr[RSI] += static_cast<std::uint64_t>(step); c.gpr[RDI] += static_cast<std::uint64_t>(step); stop_on_flags = true; break;
                default: break;
            }
            if (!rep) break;
            --rcx;
            if (stop_on_flags && ((in.rep && !flag(ZF)) || (in.repne && flag(ZF)))) break;
        }
    }

    void jump_if(bool taken) {
        if (taken) c.rip = in.ops[0].kind == OpKind::Rel ? in.ops[0].target : get(0, 8);
    }

    // --- main dispatch ---------------------------------------------------------------------------
    void run() {
        const auto& table = op_table();
        auto it = table.find(in.mnemonic);
        if (it == table.end()) throw GuestStop{StopReason::Unsupported, std::string(in.mnemonic)};
        const Op op = it->second.op;
        const int cc = it->second.cond;
        switch (op) {
            case Op::Mov: case Op::Movabs: {
                if (in.ops[0].kind == OpKind::Reg && in.ops[0].reg.cls == RegClass::Seg) break;
                put(0, get(1, size(0)));
                break;
            }
            case Op::Movzx: put(0, get(1)); break;
            case Op::Movsx: case Op::Movsxd: put(0, static_cast<std::uint64_t>(sext(get(1), size(1))) & mask_of(size(0))); break;
            case Op::Lea: {
                std::uint64_t a = ea(in.ops[1]);
                if (in.ops[1].mem.seg.valid()) a -= in.ops[1].mem.seg.num == 4 ? c.fs_base : in.ops[1].mem.seg.num == 5 ? c.gs_base : 0;
                put(0, a);
                break;
            }
            case Op::Xchg: {
                if (in.op_count < 2) break;   // nop
                std::uint64_t a = get(0), b = get(1);
                put(0, b);
                put(1, a);
                break;
            }
            case Op::Push: {
                int sz = in.ops[0].kind == OpKind::Imm ? (in.opsize ? 2 : 8) : (size(0) == 2 ? 2 : 8);
                if (in.ops[0].kind == OpKind::Reg && in.ops[0].reg.cls == RegClass::Seg) sz = 8;
                std::uint64_t v = in.ops[0].kind == OpKind::Imm ? static_cast<std::uint64_t>(in.ops[0].imm) : get(0, sz);
                push(v, sz);
                break;
            }
            case Op::Pop: {
                const int sz = size(0) == 2 ? 2 : 8;
                const std::uint64_t v = pop(sz);
                put(0, v);   // pop [rsp+x] uses the incremented rsp, as the CPU does
                break;
            }
            case Op::Leave: c.gpr[RSP] = c.gpr[RBP]; c.gpr[RBP] = pop(); break;
            case Op::Bswap: {
                std::uint64_t v = get(0);
                put(0, size(0) == 8 ? __builtin_bswap64(v) : __builtin_bswap32(static_cast<std::uint32_t>(v)));
                break;
            }
            case Op::Add: put(0, add_flags(get(0), get(1, size(0)), false, size(0))); break;
            case Op::Adc: put(0, add_flags(get(0), get(1, size(0)), flag(CF), size(0))); break;
            case Op::Sub: put(0, sub_flags(get(0), get(1, size(0)), false, size(0))); break;
            case Op::Sbb: put(0, sub_flags(get(0), get(1, size(0)), flag(CF), size(0))); break;
            case Op::Cmp: sub_flags(get(0), get(1, size(0)), false, size(0)); break;
            case Op::And: put(0, logic_flags(get(0) & get(1, size(0)), size(0))); break;
            case Op::Or: put(0, logic_flags(get(0) | get(1, size(0)), size(0))); break;
            case Op::Xor: put(0, logic_flags(get(0) ^ get(1, size(0)), size(0))); break;
            case Op::Test: logic_flags(get(0) & get(1, size(0)), size(0)); break;
            case Op::Inc: put(0, add_flags(get(0), 1, false, size(0), false)); break;
            case Op::Dec: put(0, sub_flags(get(0), 1, false, size(0), false)); break;
            case Op::Neg: {
                std::uint64_t v = get(0);
                std::uint64_t r = sub_flags(0, v, false, size(0));
                set_flag(CF, (v & mask_of(size(0))) != 0);
                put(0, r);
                break;
            }
            case Op::Not: put(0, ~get(0)); break;
            case Op::Mul: case Op::Imul: {
                const int sz = size(0);
                const std::uint64_t m = mask_of(sz);
                if (in.op_count == 1) {
                    const std::uint64_t a = c.gpr[RAX] & m, b = get(0);
                    unsigned __int128 wide;
                    bool overflow;
                    if (op == Op::Mul) {
                        wide = static_cast<unsigned __int128>(a) * b;
                        overflow = (wide >> (8 * sz)) != 0;
                    } else {
                        __int128 sw = static_cast<__int128>(sext(a, sz)) * sext(b, sz);
                        wide = static_cast<unsigned __int128>(sw);
                        overflow = sw != static_cast<__int128>(sext(static_cast<std::uint64_t>(wide) & m, sz));
                    }
                    const std::uint64_t lo = static_cast<std::uint64_t>(wide) & m;
                    const std::uint64_t hi = static_cast<std::uint64_t>(wide >> (8 * sz)) & m;
                    if (sz == 1) set_reg({RegClass::Gpr16, 0}, (hi << 8) | lo);
                    else {
                        Reg ra{sz == 8 ? RegClass::Gpr64 : sz == 4 ? RegClass::Gpr32 : RegClass::Gpr16, RAX};
                        Reg rd{ra.cls, RDX};
                        set_reg(ra, lo);
                        set_reg(rd, hi);
                    }
                    set_flag(CF, overflow);
                    set_flag(OF, overflow);
                    szp(lo, sz);
                } else {
                    // two / three operand imul: truncated signed product
                    const std::uint64_t a = in.op_count == 3 ? get(1) : get(0);
                    const std::uint64_t b = in.op_count == 3 ? get(2, sz) : get(1, sz);
                    const __int128 sw = static_cast<__int128>(sext(a & m, sz)) * sext(b & m, sz);
                    const std::uint64_t r = static_cast<std::uint64_t>(sw) & m;
                    const bool overflow = sw != static_cast<__int128>(sext(r, sz));
                    set_flag(CF, overflow);
                    set_flag(OF, overflow);
                    szp(r, sz);
                    put(0, r);
                }
                break;
            }
            case Op::Div: case Op::Idiv: {
                const int sz = size(0);
                const std::uint64_t m = mask_of(sz);
                const std::uint64_t d = get(0) & m;
                if (d == 0) throw GuestStop{StopReason::Fault, "divide error (#DE): division by zero"};
                std::uint64_t lo, hi;
                if (sz == 1) {
                    lo = c.gpr[RAX] & 0xff;
                    hi = (c.gpr[RAX] >> 8) & 0xff;
                } else {
                    lo = c.gpr[RAX] & m;
                    hi = c.gpr[RDX] & m;
                }
                const unsigned __int128 dividend = (static_cast<unsigned __int128>(hi) << (8 * sz)) | lo;
                std::uint64_t q, r;
                if (op == Op::Div) {
                    const unsigned __int128 qq = dividend / d;
                    if (qq > m) throw GuestStop{StopReason::Fault, "divide error (#DE): quotient overflow"};
                    q = static_cast<std::uint64_t>(qq);
                    r = static_cast<std::uint64_t>(dividend % d);
                } else {
                    __int128 sd = static_cast<__int128>(dividend);
                    if (sz < 8) sd = (sd << (128 - 16 * sz)) >> (128 - 16 * sz);   // sign-extend 2*size bits
                    const __int128 sdv = sext(d, sz);
                    if (sdv == -1 && sd == -(static_cast<__int128>(1) << (16 * sz - 1)))
                        throw GuestStop{StopReason::Fault, "divide error (#DE): quotient overflow"};
                    const __int128 qq = sd / sdv;
                    const __int128 lim = static_cast<__int128>(1) << (8 * sz - 1);
                    if (qq >= lim || qq < -lim) throw GuestStop{StopReason::Fault, "divide error (#DE): quotient overflow"};
                    q = static_cast<std::uint64_t>(qq) & m;
                    r = static_cast<std::uint64_t>(sd % sdv) & m;
                }
                if (sz == 1) set_reg({RegClass::Gpr16, 0}, (r << 8) | q);
                else {
                    Reg ra{sz == 8 ? RegClass::Gpr64 : sz == 4 ? RegClass::Gpr32 : RegClass::Gpr16, RAX};
                    set_reg(ra, q);
                    set_reg({ra.cls, RDX}, r);
                }
                break;
            }
            case Op::Shl: case Op::Shr: case Op::Sar: case Op::Rol: case Op::Ror: case Op::Rcl: case Op::Rcr: shift(op); break;
            case Op::Shld: double_shift(true); break;
            case Op::Shrd: double_shift(false); break;
            case Op::Bt: case Op::Bts: case Op::Btr: case Op::Btc: bit_op(op); break;
            case Op::Bsf: case Op::Bsr: {
                const std::uint64_t v = get(1) & mask_of(size(1));
                set_flag(ZF, v == 0);
                if (v) put(0, op == Op::Bsf ? static_cast<std::uint64_t>(std::countr_zero(v)) : static_cast<std::uint64_t>(63 - std::countl_zero(v)));
                break;
            }
            case Op::Tzcnt: case Op::Lzcnt: case Op::Popcnt: {
                const int sz = size(0);
                const std::uint64_t v = get(1) & mask_of(sz);
                std::uint64_t r;
                if (op == Op::Popcnt) {
                    r = static_cast<std::uint64_t>(std::popcount(v));
                    c.rflags &= ~kStatusFlags;
                    set_flag(ZF, v == 0);
                } else {
                    r = op == Op::Tzcnt ? (v ? static_cast<std::uint64_t>(std::countr_zero(v)) : static_cast<std::uint64_t>(8 * sz))
                                        : static_cast<std::uint64_t>(std::countl_zero(v) - (64 - 8 * sz));
                    set_flag(CF, v == 0);
                    set_flag(ZF, r == 0);
                }
                put(0, r);
                break;
            }
            case Op::Xadd: {
                const std::uint64_t a = get(0), b = get(1);
                const std::uint64_t r = add_flags(a, b, false, size(0));
                put(1, a);
                put(0, r);
                break;
            }
            case Op::Cmpxchg: {
                const int sz = size(0);
                Reg acc{sz == 8 ? RegClass::Gpr64 : sz == 4 ? RegClass::Gpr32 : sz == 2 ? RegClass::Gpr16 : RegClass::Gpr8, RAX};
                const std::uint64_t d = get(0);
                sub_flags(reg(acc), d, false, sz);
                if (flag(ZF)) put(0, get(1));
                else set_reg(acc, d);
                break;
            }
            case Op::Cbw: set_reg({RegClass::Gpr16, RAX}, static_cast<std::uint64_t>(sext(c.gpr[RAX] & 0xff, 1))); break;
            case Op::Cwde: set_reg({RegClass::Gpr32, RAX}, static_cast<std::uint64_t>(sext(c.gpr[RAX] & 0xffff, 2))); break;
            case Op::Cdqe: c.gpr[RAX] = static_cast<std::uint64_t>(sext(c.gpr[RAX] & 0xffffffff, 4)); break;
            case Op::Cwd: set_reg({RegClass::Gpr16, RDX}, (c.gpr[RAX] & 0x8000) ? 0xffff : 0); break;
            case Op::Cdq: set_reg({RegClass::Gpr32, RDX}, (c.gpr[RAX] & 0x80000000) ? 0xffffffff : 0); break;
            case Op::Cqo: c.gpr[RDX] = (c.gpr[RAX] >> 63) ? ~0ull : 0; break;
            case Op::Jmp:
                if (in.ops[0].kind == OpKind::Mem && (in.ops[0].size == 6 || in.ops[0].size == 10))
                    throw GuestStop{StopReason::Unsupported, "far jmp"};
                jump_if(true);
                break;
            case Op::Jcc: jump_if(cond(cc)); break;
            case Op::Call: {
                if (in.ops[0].kind == OpKind::Mem && (in.ops[0].size == 6 || in.ops[0].size == 10))
                    throw GuestStop{StopReason::Unsupported, "far call"};
                const std::uint64_t target = in.ops[0].kind == OpKind::Rel ? in.ops[0].target : get(0, 8);
                push(c.rip);
                c.rip = target;
                break;
            }
            case Op::Ret: {
                const std::uint64_t t = pop();
                if (in.op_count == 1) c.gpr[RSP] += static_cast<std::uint64_t>(in.ops[0].imm & 0xffff);
                c.rip = t;
                break;
            }
            case Op::Loop: case Op::Loope: case Op::Loopne: {
                std::uint64_t& rcx = c.gpr[RCX];
                rcx = in.addrsize ? ((rcx - 1) & 0xffffffff) : rcx - 1;
                bool t = rcx != 0;
                if (op == Op::Loope) t = t && flag(ZF);
                if (op == Op::Loopne) t = t && !flag(ZF);
                jump_if(t);
                break;
            }
            case Op::Jrcxz: jump_if(c.gpr[RCX] == 0); break;
            case Op::Jecxz: jump_if((c.gpr[RCX] & 0xffffffff) == 0); break;
            case Op::Cmov: {
                const std::uint64_t v = get(1);   // the source is read (and may fault) even if not taken
                if (cond(cc)) put(0, v);
                else if (in.ops[0].reg.cls == RegClass::Gpr32) put(0, get(0));   // still zero-extends
                break;
            }
            case Op::Set: put(0, cond(cc) ? 1 : 0); break;
            case Op::Movs: case Op::Stos: case Op::Lods: case Op::Scas: case Op::Cmps: string_op(op, cc); break;
            case Op::Clc: set_flag(CF, false); break;
            case Op::Stc: set_flag(CF, true); break;
            case Op::Cmc: set_flag(CF, !flag(CF)); break;
            case Op::Cld: set_flag(DF, false); break;
            case Op::Std: set_flag(DF, true); break;
            case Op::Lahf: set_reg({RegClass::Gpr8High, RAX}, (c.rflags & 0xd5) | 2); break;
            case Op::Sahf: c.rflags = (c.rflags & ~0xd5ull) | ((c.gpr[RAX] >> 8) & 0xd5); break;
            case Op::Pushf: push(c.rflags & 0x0000000000fcffffull); break;   // VM and RF read as 0
            case Op::Popf: {
                const std::uint64_t v = pop();
                const std::uint64_t writable = kStatusFlags | DF | TF | (1ull << 21) /*ID*/ | (1ull << 18) /*AC*/;
                c.rflags = (c.rflags & ~writable) | (v & writable) | 2;
                if (c.rflags & TF) throw GuestStop{StopReason::Unsupported, "trap flag (single-step anti-debugging)"};
                break;
            }
            case Op::Nop: break;
            case Op::FpuStoreCw: put(0, 0x037f); break;   // x87 is not emulated; report the default control word
            case Op::FpuStoreSw: put(0, 0); break;
            case Op::Syscall: if (e.os == Emulator::Os::Windows) e.windows_syscall(); else e.do_syscall(); break;
            case Op::Int: {
                const auto vec = static_cast<std::uint64_t>(in.ops[0].imm & 0xff);
                SyscallEvent ev;
                ev.index = e.icount_;
                ev.rip = in.address;
                ev.number = c.gpr[RAX] & 0xffffffff;
                ev.name = vec == 0x80 ? "int 0x80" : "int";
                ev.detail = vec == 0x80 ? "legacy 32-bit system call ABI (eax=" + std::to_string(ev.number) + "), not executed" : "software interrupt " + std::to_string(vec);
                ev.result = -38;
                ev.tag = "legacy";
                e.syscalls_.push_back(ev);
                c.gpr[RAX] = static_cast<std::uint64_t>(-38);
                break;
            }
            case Op::Int3: throw GuestStop{StopReason::Breakpoint, ""};
            case Op::Hlt: throw GuestStop{StopReason::Halt, ""};
            case Op::Ud: throw GuestStop{StopReason::InvalidInstruction, std::string(in.mnemonic)};
            case Op::Cpuid: {
                // a deliberately small, deterministic CPU: "x64emu" vendor, SSE2, no AVX
                const std::uint32_t leaf = static_cast<std::uint32_t>(c.gpr[RAX]);
                std::uint32_t a = 0, b = 0, cx = 0, d = 0;
                if (leaf == 0) {
                    a = 1;
                    std::memcpy(&b, "x64e", 4);
                    std::memcpy(&d, "mu  ", 4);
                    std::memcpy(&cx, "emu ", 4);
                } else if (leaf == 1) {
                    a = 0x000906ea;
                    d = (1u << 0) | (1u << 4) | (1u << 8) | (1u << 15) | (1u << 23) | (1u << 25) | (1u << 26);   // fpu tsc cx8 cmov mmx sse sse2
                    cx = 1u << 23;   // popcnt
                }
                c.gpr[RAX] = a;
                c.gpr[RBX] = b;
                c.gpr[RCX] = cx;
                c.gpr[RDX] = d;
                SyscallEvent ev{e.icount_, in.address, leaf, "cpuid", "leaf " + std::to_string(leaf) + " (environment fingerprinting)", 0, "probe"};
                if (e.syscalls_.size() < 100000) e.syscalls_.push_back(ev);
                break;
            }
            case Op::Rdtsc: {
                const std::uint64_t t = e.icount_ * 3;   // deterministic clock
                c.gpr[RAX] = t & 0xffffffff;
                c.gpr[RDX] = t >> 32;
                break;
            }
            case Op::Xgetbv: c.gpr[RAX] = 3; c.gpr[RDX] = 0; break;   // x87 + SSE state
            // ---- SSE subset ----
            case Op::MovdqX: vput(0, vget(1)); break;
            case Op::MovQ: case Op::MovD: {
                const int n = op == Op::MovQ ? 8 : 4;
                if (is_xmm(0)) {
                    V128 v{};
                    std::uint64_t x = 0;
                    if (is_xmm(1)) std::memcpy(&x, c.xmm[in.ops[1].reg.num & 15].data(), 8);
                    else x = get(1, n);
                    std::memcpy(v.data(), &x, static_cast<std::size_t>(n));
                    c.xmm[in.ops[0].reg.num & 15] = v;
                } else if (is_xmm(1)) {
                    std::uint64_t x = 0;
                    std::memcpy(&x, c.xmm[in.ops[1].reg.num & 15].data(), static_cast<std::size_t>(n));
                    if (in.ops[0].kind == OpKind::Mem) store(ea(in.ops[0]), x, n);
                    else put(0, x);
                } else {
                    throw GuestStop{StopReason::Unsupported, "mmx register"};
                }
                break;
            }
            case Op::Pxor: lanes<std::uint64_t>([](auto a, auto b) { return a ^ b; }); break;
            case Op::Por: lanes<std::uint64_t>([](auto a, auto b) { return a | b; }); break;
            case Op::Pand: lanes<std::uint64_t>([](auto a, auto b) { return a & b; }); break;
            case Op::Pandn: lanes<std::uint64_t>([](auto a, auto b) { return ~a & b; }); break;
            case Op::PaddB: lanes<std::uint8_t>([](auto a, auto b) { return static_cast<std::uint8_t>(a + b); }); break;
            case Op::PaddW: lanes<std::uint16_t>([](auto a, auto b) { return static_cast<std::uint16_t>(a + b); }); break;
            case Op::PaddD: lanes<std::uint32_t>([](auto a, auto b) { return a + b; }); break;
            case Op::PaddQ: lanes<std::uint64_t>([](auto a, auto b) { return a + b; }); break;
            case Op::PsubB: lanes<std::uint8_t>([](auto a, auto b) { return static_cast<std::uint8_t>(a - b); }); break;
            case Op::PsubW: lanes<std::uint16_t>([](auto a, auto b) { return static_cast<std::uint16_t>(a - b); }); break;
            case Op::PsubD: lanes<std::uint32_t>([](auto a, auto b) { return a - b; }); break;
            case Op::PsubQ: lanes<std::uint64_t>([](auto a, auto b) { return a - b; }); break;
            case Op::PcmpeqB: lanes<std::uint8_t>([](auto a, auto b) { return static_cast<std::uint8_t>(a == b ? 0xff : 0); }); break;
            case Op::PcmpeqW: lanes<std::uint16_t>([](auto a, auto b) { return static_cast<std::uint16_t>(a == b ? 0xffff : 0); }); break;
            case Op::PcmpeqD: lanes<std::uint32_t>([](auto a, auto b) { return a == b ? 0xffffffffu : 0u; }); break;
            case Op::Pmovmskb: {
                if (!is_xmm(1)) throw GuestStop{StopReason::Unsupported, "mmx register"};
                const V128& v = c.xmm[in.ops[1].reg.num & 15];
                std::uint64_t m = 0;
                for (int k = 0; k < 16; ++k) m |= static_cast<std::uint64_t>(v[k] >> 7) << k;
                put(0, m);
                break;
            }
            case Op::Pshufd: {
                const V128 s = vget(1);
                const auto imm = static_cast<unsigned>(in.ops[2].imm);
                V128 r{};
                for (int k = 0; k < 4; ++k) std::memcpy(r.data() + 4 * k, s.data() + 4 * ((imm >> (2 * k)) & 3), 4);
                vput(0, r);
                break;
            }
            case Op::Punpcklqdq: {
                V128 a = vget(0), b = vget(1);
                std::memcpy(a.data() + 8, b.data(), 8);
                vput(0, a);
                break;
            }
            case Op::Unknown: throw GuestStop{StopReason::Unsupported, std::string(in.mnemonic)};
        }
    }
};

// ------------------------------------------------------------------------------------------
Emulator::Emulator(Options opts) : opts_(std::move(opts)), mem_(opts_.max_memory) {
    mem_.on_write = [this](std::uint64_t addr, std::size_t n) {
        const std::uint64_t first = addr / Memory::kPageSize, last = (addr + n - 1) / Memory::kPageSize;
        for (std::uint64_t p = first; p <= last; ++p) {
            // invalidate cached decodes of this page: the code may have changed
            if (auto it = icache_pages_.find(p); it != icache_pages_.end()) {
                for (auto a : it->second) icache_.erase(a);
                icache_pages_.erase(it);
            }
            if (tracking_) {
                auto& bits = written_[p];
                if (bits.empty()) bits.assign(Memory::kPageSize, false);
                const std::uint64_t lo = std::max(addr, p * Memory::kPageSize);
                const std::uint64_t hi = std::min(addr + n, (p + 1) * Memory::kPageSize);
                for (std::uint64_t a = lo; a < hi; ++a) bits[a % Memory::kPageSize] = true;
                page_writer_[p] = current_rip_;
            }
        }
    };
}

void Emulator::begin_tracking() {
    tracking_ = true;
    written_.clear();
}

void Emulator::stop(StopReason r, std::string detail) {
    stop_ = r;
    stop_detail_ = std::move(detail);
}

// If the instruction about to run was written by the guest, record a new code layer: the
// contiguous run of written bytes around it, snapshotted now. Its bits are then cleared so a
// later rewrite of the same memory (the next unpacking stage) is reported as a new layer.
void Emulator::check_written_code(std::uint64_t addr, std::size_t len) {
    if (!tracking_ || written_.empty()) return;
    bool hit = false;
    for (std::size_t i = 0; i < len && !hit; ++i) {
        auto it = written_.find((addr + i) / Memory::kPageSize);
        hit = it != written_.end() && it->second[(addr + i) % Memory::kPageSize];
    }
    if (!hit) return;
    auto is_written = [&](std::uint64_t a) {
        auto it = written_.find(a / Memory::kPageSize);
        return it != written_.end() && it->second[a % Memory::kPageSize];
    };
    std::uint64_t start = addr, end = addr + 1;
    while (start > 0 && addr - start < (16u << 20) && is_written(start - 1)) --start;
    while (end - addr < (16u << 20) && is_written(end)) ++end;
    CodeLayer layer;
    layer.number = static_cast<int>(layers_.size()) + 1;
    layer.first_exec = addr;
    layer.start = start;
    layer.end = end;
    layer.writer_rip = page_writer_.count(addr / Memory::kPageSize) ? page_writer_[addr / Memory::kPageSize] : 0;
    layer.at_instruction = icount_;
    layer.bytes = mem_.read_bytes(start, static_cast<std::size_t>(end - start));
    layers_.push_back(std::move(layer));
    for (std::uint64_t a = start; a < end; ++a) {
        auto it = written_.find(a / Memory::kPageSize);
        if (it != written_.end()) it->second[a % Memory::kPageSize] = false;
    }
}

void Emulator::trace_line(const Instruction& insn, const Cpu& before) {
    static constexpr const char* kNames[16] = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                               "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
    std::string changes;
    char buf[64];
    for (int r = 0; r < 16; ++r) {
        if (cpu_.gpr[r] != before.gpr[r]) {
            std::snprintf(buf, sizeof buf, " %s=0x%llx", kNames[r], static_cast<unsigned long long>(cpu_.gpr[r]));
            changes += buf;
        }
    }
    if ((cpu_.rflags ^ before.rflags) & kStatusFlags) {
        changes += " [";
        static constexpr std::pair<std::uint64_t, char> kF[] = {{CF, 'C'}, {PF, 'P'}, {AF, 'A'}, {ZF, 'Z'}, {SF, 'S'}, {OF, 'O'}};
        for (auto [f, ch] : kF) changes += (cpu_.rflags & f) ? ch : '-';
        changes += "]";
    }
    std::fprintf(opts_.trace_out, "%10llu  %012llx  %-44s%s\n", static_cast<unsigned long long>(icount_),
                 static_cast<unsigned long long>(insn.address), x64dis::format(insn).c_str(), changes.c_str());
}

bool Emulator::step() {
    if (stop_ != StopReason::Running) return false;
    if (icount_ >= opts_.max_instructions) {
        stop(StopReason::InstructionLimit);
        return false;
    }
    const std::uint64_t pc = cpu_.rip;
    if (auto h = hooks_.find(pc); h != hooks_.end()) {
        // emulated API: runs on the host, then returns to the caller like a function
        current_rip_ = pc;
        ++icount_;
        const Cpu before = cpu_;
        try {
            h->second(*this);
        } catch (const Fault& f) {
            cpu_ = before;
            stop(StopReason::Fault, f.what());
        }
        return stop_ == StopReason::Running;
    }
    try {
        Instruction insn;
        if (auto it = icache_.find(pc); it != icache_.end()) {
            insn = it->second;
        } else {
            std::uint8_t buf[15];
            const std::size_t n = mem_.fetch(pc, buf, sizeof buf);
            insn = x64dis::decode(buf, n, pc);
            if (insn.valid()) {
                icache_[pc] = insn;
                icache_pages_[pc / Memory::kPageSize].push_back(pc);
                if ((pc + insn.length - 1) / Memory::kPageSize != pc / Memory::kPageSize)
                    icache_pages_[(pc + insn.length - 1) / Memory::kPageSize].push_back(pc);
            }
        }
        if (!insn.valid()) {
            char b[48];
            std::snprintf(b, sizeof b, "undecodable bytes at 0x%llx", static_cast<unsigned long long>(pc));
            stop(StopReason::InvalidInstruction, b);
            return false;
        }
        check_written_code(pc, insn.length);
        if (visited_.size() < (1u << 22)) visited_[pc] = 1;
        const Cpu before = cpu_;
        current_rip_ = pc;
        cpu_.rip = pc + insn.length;
        ++icount_;
        try {
            Exec{*this, cpu_, insn}.run();
        } catch (...) {
            cpu_ = before;   // faults are precise: no partial register state
            cpu_.rip = pc;
            throw;
        }
        if (opts_.trace && icount_ <= opts_.trace_limit) trace_line(insn, before);
    } catch (const Fault& f) {
        stop(StopReason::Fault, f.what());
    } catch (const GuestStop& g) {
        if (g.reason == StopReason::Unsupported) ++unsupported_[g.detail];
        if (g.reason == StopReason::Halt || g.reason == StopReason::Breakpoint) cpu_.rip = pc + 1;
        stop(g.reason, g.detail);
    }
    return stop_ == StopReason::Running;
}

StopReason Emulator::run() {
    while (step()) {
    }
    return stop_;
}

}  // namespace x64emu
