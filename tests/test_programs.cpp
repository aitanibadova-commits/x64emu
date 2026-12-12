// End-to-end runs of the programs in examples/.
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "test.hpp"
#include "x64emu/emulator.hpp"
#include "x64emu/loader.hpp"

using namespace x64emu;

namespace {
std::vector<std::uint8_t> slurp(const std::string& name) {
    std::ifstream in(std::string(X64EMU_EXAMPLES) + "/" + name, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}
}  // namespace

TEST(xor_encoded_payload_is_decoded_and_run) {
    Emulator emu;
    load_raw(emu, slurp("xor_hello.bin"));
    emu.run();
    CHECK(emu.stop_reason() == StopReason::Exit);
    CHECK_EQ(emu.stdout_data(), std::string("hello from the decoded payload\n"));
    CHECK_EQ(emu.layers().size(), 1u);
}

TEST(two_stage_payload_yields_two_layers) {
    Emulator emu;
    load_raw(emu, slurp("two_stage.bin"));
    emu.run();
    CHECK_EQ(emu.exit_code(), 7);
    CHECK_EQ(emu.stdout_data(), std::string("stage3"));
    CHECK_EQ(emu.layers().size(), 2u);
    if (emu.layers().size() == 2) CHECK(emu.layers()[1].start > emu.layers()[0].start);
}

TEST(freestanding_static_elf) {
    auto file = slurp("primes");
    CHECK(is_elf(file));
    Emulator emu;
    load_elf(emu, file, {"primes"});
    emu.run();
    CHECK(emu.stop_reason() == StopReason::Exit);
    CHECK_EQ(emu.stdout_data(), std::string("primes below 2000: 303, sum 277050, largest 1999\n"));
    CHECK_EQ(emu.exit_code(), 303 & 0xff);
    CHECK(emu.layers().empty());
}

TEST(dynamic_executables_are_rejected) {
    std::ifstream in("/bin/ls", std::ios::binary);
    std::vector<std::uint8_t> ls{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    if (ls.empty()) return;
    Emulator emu;
    bool rejected = false;
    try {
        load_elf(emu, ls, {"ls"});
    } catch (const LoadError& e) {
        rejected = std::string(e.what()).find("dynamically linked") != std::string::npos;
    }
    CHECK(rejected);
}
