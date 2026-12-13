// x64emu: run untrusted x86-64 code inside an emulator and report what it does.
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <vector>

#include "x64dis/decoder.hpp"
#include "x64emu/emulator.hpp"
#include "x64emu/loader.hpp"
#include "x64emu/windows.hpp"

using namespace x64emu;

namespace {

void usage() {
    std::fputs(
        "usage: x64emu [options] <file> [-- guest arguments]\n"
        "\n"
        "Runs a static x86-64 ELF executable or raw shellcode in an emulator. Guest code is never\n"
        "executed natively and system calls are never passed to the host: they are recorded.\n"
        "\n"
        "options:\n"
        "  --raw            treat the input as raw code even if it looks like ELF or PE\n"
        "  --windows        run raw code in an emulated Windows process (TEB/PEB, system DLLs)\n"
        "  --base ADDR      load address for raw code (default 0x400000)\n"
        "  --entry OFF      entry offset into raw code (default 0)\n"
        "  --max N          stop after N instructions (default 50,000,000)\n"
        "  --stdin TEXT     data returned by read(0, ...)\n"
        "  --trace          print every instruction with changed registers and flags\n"
        "  --dump DIR       save each runtime-generated code layer to DIR\n"
        "  --json           machine-readable report\n",
        stderr);
}

std::string hex(std::uint64_t v) {
    char b[24];
    std::snprintf(b, sizeof b, "0x%llx", static_cast<unsigned long long>(v));
    return b;
}

std::string json_str(const std::string& s) {
    std::string o = "\"";
    for (unsigned char c : s) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (c < 0x20 || c > 0x7e) {
                    char b[8];
                    std::snprintf(b, sizeof b, "\\u%04x", c);
                    o += b;
                } else {
                    o += static_cast<char>(c);
                }
        }
    }
    return o + "\"";
}

std::string printable(const std::string& s, std::size_t max) {
    std::string o;
    for (std::size_t i = 0; i < s.size() && i < max; ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == '\n') o += "\n    ";
        else if (c == '\t' || (c >= 0x20 && c < 0x7f)) o += static_cast<char>(c);
        else { char b[8]; std::snprintf(b, sizeof b, "\\x%02x", c); o += b; }
    }
    if (s.size() > max) o += "...";
    return o;
}

// One-line conclusions an analyst would write after reading the trace.
std::vector<std::string> summarize(const Emulator& emu) {
    std::vector<std::string> out;
    std::set<std::string> seen;
    auto add = [&](const std::string& s) {
        if (seen.insert(s).second) out.push_back(s);
    };
    if (!emu.layers().empty())
        add("generates code at runtime and executes it (" + std::to_string(emu.layers().size()) + " layer" + (emu.layers().size() > 1 ? "s" : "") + "): packed or encoded payload");
    std::size_t resolved = 0;
    for (const auto& s : emu.syscalls()) {
        const std::string api = s.name.substr(s.name.find('!') == std::string::npos ? 0 : s.name.find('!') + 1);   // Windows: "dll!Function"
        if (s.tag == "network" && (s.name == "connect" || s.name == "bind")) add("network: " + s.name + " " + s.detail.substr(s.detail.find(',') == std::string::npos ? 0 : s.detail.find(',') + 2));
        if (s.tag == "network" && s.name.find('!') != std::string::npos && api != "socket" && api != "WSASocketA" && api != "InternetOpenA" && api != "WinHttpOpen")
            add("network: " + api + " " + s.detail);
        if (s.tag == "injection") add("process injection API: " + api + " " + s.detail);
        if (s.tag == "registry" && s.detail.find("[autostart location]") != std::string::npos) add("persistence through an autostart registry key: " + s.detail.substr(0, s.detail.find("  [")));
        else if (s.tag == "registry" && api.starts_with("RegSetValue")) add("modifies the registry: " + s.detail);
        if (s.tag == "persistence" && api.starts_with("CreateService")) add("installs a service: " + s.detail);
        if (s.tag == "mutex" && api.starts_with("CreateMutex")) add("creates mutex " + s.detail + " (infection marker / single-instance check)");
        if (s.tag == "spy") add("input monitoring (keylogger pattern): " + api);
        if (s.tag == "crypto" && (api == "CryptEncrypt" || api == "CryptGenKey" || api == "CryptImportKey")) add("encrypts data with CryptoAPI (" + api + ")");
        if (s.tag == "evasion") add("direct system calls that bypass API monitoring");
        if (s.tag == "memory" && (s.detail.find("PAGE_EXECUTE_READWRITE") != std::string::npos)) add("allocates RWX memory (" + api + ")");
        if (s.tag == "memory" && s.detail.find("made executable") != std::string::npos && s.name.find('!') != std::string::npos) add("makes writable memory executable (" + api + ")");
        if (s.tag == "resolve" && api == "GetProcAddress") ++resolved;
        if (s.tag == "ui") add("shows a message box: " + s.detail);
        if (s.tag == "network" && s.name == "dup2" && s.detail.find("reverse-shell") != std::string::npos) add("redirects stdin/stdout/stderr to a socket (reverse shell pattern)");
        if (s.tag == "exec") add("tries to execute: " + s.detail);
        if (s.tag == "file") add("file access: " + api + " " + s.detail);
        if (s.tag == "anti-debug") add("anti-debugging: " + api + " " + s.detail);
        if (s.tag == "privilege" && api != "OpenProcessToken") add("privilege change attempt: " + api + (s.detail.empty() ? "" : " " + s.detail));
        if (s.name == "mprotect" && s.detail.find("made executable") != std::string::npos) add("makes writable memory executable (mprotect)");
        if (s.name == "mmap" && s.detail.find("RWX") != std::string::npos) add("allocates RWX memory (mmap)");
        if (s.name == "cpuid") add("fingerprints the CPU (cpuid)");
        if (s.tag == "legacy") add("uses the legacy int 0x80 system call interface");
        if (s.tag == "process" && (s.name == "fork" || s.name == "clone" || s.name == "vfork")) add("tries to create a process (" + s.name + ")");
    }
    if (resolved >= 3) add("resolves " + std::to_string(resolved) + " APIs at run time (GetProcAddress)");
    if (!emu.stdout_data().empty()) add("writes " + std::to_string(emu.stdout_data().size()) + " bytes to stdout");
    return out;
}

void print_text(const Emulator& emu, const std::string& input, const std::string& kind, const std::string& dump_dir) {
    std::printf("x64emu: %s (%s)\n", input.c_str(), kind.c_str());
    std::printf("stopped: %s%s%s after %llu instructions (%zu unique addresses)\n", stop_name(emu.stop_reason()),
                emu.stop_detail().empty() ? "" : ": ", emu.stop_detail().c_str(),
                static_cast<unsigned long long>(emu.instruction_count()), emu.unique_addresses());
    if (emu.stop_reason() != StopReason::Exit) std::printf("rip: %s\n", hex(emu.cpu().rip).c_str());

    if (!emu.stdout_data().empty()) std::printf("\nstdout (%zu bytes):\n    %s\n", emu.stdout_data().size(), printable(emu.stdout_data(), 2000).c_str());
    if (!emu.stderr_data().empty()) std::printf("\nstderr (%zu bytes):\n    %s\n", emu.stderr_data().size(), printable(emu.stderr_data(), 2000).c_str());

    const auto& sc = emu.syscalls();
    if (!sc.empty()) {
        std::printf("\nsystem calls and probes (%zu):\n", sc.size());
        std::size_t width = 16;
        for (const auto& s : sc) width = std::max(width, std::min<std::size_t>(s.name.size(), 34));
        const bool win = emu.os == Emulator::Os::Windows;
        std::printf("  %-10s %-14s %-*s %-10s %s\n", "insn", "rip", static_cast<int>(width), "call", "result", "details");
        std::size_t shown = 0;
        for (const auto& s : sc) {
            if (++shown > 200) { std::printf("  ... %zu more\n", sc.size() - 200); break; }
            // Windows results are handles, pointers and HRESULT/NTSTATUS codes: hex reads better
            const std::string result = win && (s.result < 0 || s.result > 0xffff) ? hex(static_cast<std::uint64_t>(s.result) & (s.result >> 32 == 0 || s.result >> 32 == -1 ? 0xffffffffull : ~0ull))
                                                                                   : std::to_string(s.result);
            const std::string tag = s.tag.empty() || s.tag == "io" ? "" : "[" + s.tag + "] ";
            std::printf("  %-10llu %-14s %-*s %-10s %s%s\n", static_cast<unsigned long long>(s.index), hex(s.rip).c_str(),
                        static_cast<int>(width), s.name.c_str(), result.c_str(), tag.c_str(), s.detail.c_str());
        }
    }

    const auto& layers = emu.layers();
    if (!layers.empty()) {
        std::printf("\ncode written at runtime and then executed (%zu layer%s):\n", layers.size(), layers.size() > 1 ? "s" : "");
        for (const auto& l : layers) {
            std::printf("  layer %d: %s-%s (%zu bytes), executed at %s after %llu instructions, written by code at %s\n",
                        l.number, hex(l.start).c_str(), hex(l.end).c_str(), l.bytes.size(), hex(l.first_exec).c_str(),
                        static_cast<unsigned long long>(l.at_instruction), hex(l.writer_rip).c_str());
            std::size_t off = static_cast<std::size_t>(l.first_exec - l.start);
            for (int k = 0; k < 12 && off < l.bytes.size(); ++k) {
                auto insn = x64dis::decode(l.bytes.data() + off, l.bytes.size() - off, l.start + off);
                std::printf("      %s  %s\n", hex(insn.address).c_str(), x64dis::format(insn).c_str());
                if (!insn.valid() || insn.flow == x64dis::Flow::Ret || insn.flow == x64dis::Flow::Jump) break;
                off += insn.length;
            }
            if (!dump_dir.empty()) {
                std::filesystem::create_directories(dump_dir);
                const std::string path = dump_dir + "/layer" + std::to_string(l.number) + "-" + hex(l.start) + ".bin";
                std::ofstream(path, std::ios::binary).write(reinterpret_cast<const char*>(l.bytes.data()), static_cast<std::streamsize>(l.bytes.size()));
                std::printf("      saved to %s\n", path.c_str());
            }
        }
    }

    if (!emu.unsupported().empty()) {
        std::printf("\nunsupported instructions:\n");
        for (const auto& [m, n] : emu.unsupported()) std::printf("  %s (%llu)\n", m.c_str(), static_cast<unsigned long long>(n));
    }

    const auto summary = summarize(emu);
    if (!summary.empty()) {
        std::printf("\nbehavior:\n");
        for (const auto& s : summary) std::printf("  - %s\n", s.c_str());
    }
}

void print_json(const Emulator& emu, const std::string& input, const std::string& kind) {
    std::printf("{\n  \"input\": %s,\n  \"kind\": %s,\n", json_str(input).c_str(), json_str(kind).c_str());
    std::printf("  \"stop\": {\"reason\": %s, \"detail\": %s, \"rip\": %s, \"exit_code\": %d},\n", json_str(stop_name(emu.stop_reason())).c_str(),
                json_str(emu.stop_detail()).c_str(), json_str(hex(emu.cpu().rip)).c_str(), emu.exit_code());
    std::printf("  \"instructions\": %llu,\n  \"unique_addresses\": %zu,\n", static_cast<unsigned long long>(emu.instruction_count()), emu.unique_addresses());
    std::printf("  \"stdout\": %s,\n  \"stderr\": %s,\n", json_str(emu.stdout_data()).c_str(), json_str(emu.stderr_data()).c_str());
    std::printf("  \"syscalls\": [");
    bool first = true;
    for (const auto& s : emu.syscalls()) {
        std::printf("%s\n    {\"insn\": %llu, \"rip\": %s, \"nr\": %llu, \"name\": %s, \"tag\": %s, \"result\": %lld, \"detail\": %s}", first ? "" : ",",
                    static_cast<unsigned long long>(s.index), json_str(hex(s.rip)).c_str(), static_cast<unsigned long long>(s.number),
                    json_str(s.name).c_str(), json_str(s.tag).c_str(), static_cast<long long>(s.result), json_str(s.detail).c_str());
        first = false;
    }
    std::printf("%s],\n  \"layers\": [", first ? "" : "\n  ");
    first = true;
    for (const auto& l : emu.layers()) {
        std::printf("%s\n    {\"number\": %d, \"start\": %s, \"end\": %s, \"first_exec\": %s, \"writer\": %s, \"at_instruction\": %llu}", first ? "" : ",",
                    l.number, json_str(hex(l.start)).c_str(), json_str(hex(l.end)).c_str(), json_str(hex(l.first_exec)).c_str(),
                    json_str(hex(l.writer_rip)).c_str(), static_cast<unsigned long long>(l.at_instruction));
        first = false;
    }
    std::printf("%s],\n  \"behavior\": [", first ? "" : "\n  ");
    first = true;
    for (const auto& s : summarize(emu)) {
        std::printf("%s\n    %s", first ? "" : ",", json_str(s).c_str());
        first = false;
    }
    std::printf("%s]\n}\n", first ? "" : "\n  ");
}

}  // namespace

int main(int argc, char** argv) {
    Options opts;
    RawOptions raw;
    bool force_raw = false, json = false, windows = false;
    std::string input, dump_dir;
    std::vector<std::string> guest_args;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= argc) { usage(); std::exit(2); }
            return argv[++i];
        };
        if (a == "--") { for (++i; i < argc; ++i) guest_args.emplace_back(argv[i]); break; }
        else if (a == "--raw") force_raw = true;
        else if (a == "--windows") windows = true;
        else if (a == "--base") raw.base = std::stoull(next(), nullptr, 0);
        else if (a == "--entry") raw.entry_offset = std::stoull(next(), nullptr, 0);
        else if (a == "--max") opts.max_instructions = std::stoull(next(), nullptr, 0);
        else if (a == "--stdin") opts.stdin_data = next();
        else if (a == "--trace") opts.trace = true;
        else if (a == "--dump") dump_dir = next();
        else if (a == "--json") json = true;
        else if (a == "-h" || a == "--help") { usage(); return 0; }
        else if (input.empty()) input = a;
        else { usage(); return 2; }
    }
    if (input.empty()) { usage(); return 2; }

    std::ifstream in(input, std::ios::binary);
    if (!in) { std::fprintf(stderr, "x64emu: cannot open %s\n", input.c_str()); return 1; }
    std::vector<std::uint8_t> data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());

    Emulator emu(opts);
    std::string kind;
    try {
        if (!force_raw && is_pe(data)) {
            std::string cmdline = std::filesystem::path(input).filename().string();
            for (const auto& g : guest_args) cmdline += " " + g;
            load_pe(emu, data, cmdline);
            kind = "Windows PE executable";
        } else if (!force_raw && is_elf(data)) {
            std::vector<std::string> args{std::filesystem::path(input).filename().string()};
            args.insert(args.end(), guest_args.begin(), guest_args.end());
            load_elf(emu, data, args);
            kind = "static ELF executable";
        } else {
            if (windows) load_windows_shellcode(emu, data, raw.base);
            else load_raw(emu, data, raw);
            kind = "raw code at " + hex(raw.base) + (windows ? " in an emulated Windows process" : "");
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "x64emu: %s\n", e.what());
        return 1;
    }
    emu.run();
    if (json) print_json(emu, input, kind);
    else print_text(emu, input, kind, dump_dir);
    return 0;
}
