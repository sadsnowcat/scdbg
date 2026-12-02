#include "cli.hpp"
#include "command.hpp"
#include "utils.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {
    int failures = 0;

    void check(bool condition, const char *what) {
        if (!condition) {
            std::cerr << "FAIL: " << what << "\n";
            ++failures;
        }
    }

    scdbg::cli_options parse(std::vector<std::string> args) {
        std::vector<char *> argv;
        for (auto &arg : args) {
            argv.push_back(&arg[0]);
        }
        return scdbg::parse_cli(static_cast<int>(argv.size()), argv.data());
    }
} // namespace

int main() {
    using namespace scdbg;

    // split / trim / parse
    {
        const auto parts = split("a::b:", ':');
        check(parts.size() == 2 && parts[0] == "a" && parts[1] == "b", "split ignores empties");

        const auto words = split_ws(" \tbreak   main\t");
        check(words.size() == 2 && words[0] == "break" && words[1] == "main",
              "split_ws handles tabs and runs of spaces");

        check(trim("  x \r\n") == "x", "trim");
    }

    {
        std::uint64_t value = 0;
        check(parse_u64("0x10", value) && value == 16, "parse_u64 hex");
        check(parse_u64("16", value) && value == 16, "parse_u64 decimal");
        check(parse_u64("010", value) && value == 10,
              "parse_u64 does not treat leading 0 as octal");
        check(parse_u64("0", value) && value == 0, "parse_u64 zero");
        check(!parse_u64("0x", value), "parse_u64 rejects bare 0x");
        check(!parse_u64("", value), "parse_u64 rejects empty");
        check(!parse_u64("-1", value), "parse_u64 rejects negative");
        check(!parse_u64("12x", value), "parse_u64 rejects trailing junk");
        check(!parse_u64("18446744073709551616", value), "parse_u64 rejects overflow");
    }

    {
        int value = 0;
        check(parse_int("12", value) && value == 12, "parse_int positive");
        check(parse_int("-3", value) && value == -3, "parse_int negative");
        check(!parse_int("abc", value), "parse_int rejects junk");
        check(!parse_int("99999999999999999999", value), "parse_int rejects overflow");
    }

    // CLI
    {
        auto opts = parse({"scdbg", "prog"});
        check(opts.ok && opts.program == "prog" && opts.program_args.empty(), "cli: program only");

        opts = parse({"scdbg", "prog", "a", "b"});
        check(opts.ok && opts.program == "prog" && opts.program_args.size() == 2 &&
                  opts.program_args[0] == "a" && opts.program_args[1] == "b",
              "cli: program args");

        opts = parse({"scdbg", "--args", "prog", "a"});
        check(opts.ok && opts.program == "prog" && opts.program_args.size() == 1 &&
                  opts.program_args[0] == "a",
              "cli: --args");

        opts = parse({"scdbg", "--", "prog", "a"});
        check(opts.ok && opts.program == "prog" && opts.program_args.size() == 1,
              "cli: -- separator");

        opts = parse({"scdbg", "-ex", "c", "--batch", "prog"});
        check(opts.ok && opts.batch && opts.commands.size() == 1 && opts.commands[0] == "c" &&
                  opts.program == "prog",
              "cli: -ex + --batch");

        opts = parse({"scdbg", "--command=bt", "prog"});
        check(opts.ok && opts.commands.size() == 1 && opts.commands[0] == "bt", "cli: --command=");

        opts = parse({"scdbg", "prog", "-ex", "c"});
        check(opts.ok && opts.commands.empty() && opts.program_args.size() == 2 &&
                  opts.program_args[0] == "-ex",
              "cli: options after program go to target");

        opts = parse({"scdbg", "--attach", "1234"});
        check(opts.ok && opts.attach_pid == 1234 && opts.program.empty(), "cli: --attach");

        opts = parse({"scdbg", "-p", "1234"});
        check(opts.ok && opts.attach_pid == 1234, "cli: -p");

        opts = parse({"scdbg", "--attach=1234"});
        check(opts.ok && opts.attach_pid == 1234, "cli: --attach=");

        opts = parse({"scdbg", "--attach", "0"});
        check(!opts.ok, "cli: --attach rejects pid 0");

        opts = parse({"scdbg", "--attach", "abc"});
        check(!opts.ok, "cli: --attach rejects junk pid");

        opts = parse({"scdbg", "--attach", "1234", "prog"});
        check(!opts.ok, "cli: --attach and program are exclusive");

        opts = parse({"scdbg", "--help"});
        check(opts.ok && opts.help, "cli: help");

        opts = parse({"scdbg"});
        check(opts.ok && opts.program.empty() && opts.attach_pid <= 0,
              "cli: bare launch without program is allowed");

        opts = parse({"scdbg", "--nope", "prog"});
        check(!opts.ok, "cli: unknown option is an error");

        opts = parse({"scdbg", "--args"});
        check(!opts.ok, "cli: --args without program is an error");

        check(!usage_text().empty(), "usage text");
    }

    // command registry, help, completion
    {
        auto reg = default_command_registry();
        check(reg.resolve_name("bt") == "backtrace", "command: alias bt");
        check(reg.resolve_name("ctx") == "context", "command: alias ctx");
        check(reg.resolve_name("ni") == "nexti", "command: alias ni");
        check(reg.resolve_name("conti") == "continue", "command: unique prefix conti");
        check(reg.find("cont") == nullptr, "command: ambiguous prefix cont");
        check(reg.find("s") != nullptr && reg.find("s")->name == "step", "command: exact alias s");
        check(reg.resolve_name("r") == "run", "command: alias r");
        check(reg.resolve_name("file") == "file", "command: file");
        check(reg.allowed_when_exited("file"), "command: file allowed when idle/exited");
        check(reg.allowed_when_exited("run"), "command: run allowed when idle/exited");
        check(reg.allowed_when_exited("break"), "command: break allowed before run");
        check(reg.allowed_when_exited("show"), "command: show allowed when exited");
        check(reg.allowed_when_exited("source"), "command: source allowed when exited");
        check(!reg.allowed_when_exited("context"), "command: context requires running target");

        const auto cmd_comp = reg.complete("con");
        check(std::find(cmd_comp.begin(), cmd_comp.end(), "continue") != cmd_comp.end() &&
                  std::find(cmd_comp.begin(), cmd_comp.end(), "context") != cmd_comp.end(),
              "command: prefix completion");

        const auto sub_comp = reg.complete("show con");
        check(std::find(sub_comp.begin(), sub_comp.end(), "show context") != sub_comp.end() &&
                  std::find(sub_comp.begin(), sub_comp.end(), "show context-sections") !=
                      sub_comp.end(),
              "command: subcommand completion");

        const auto sym_comp = reg.complete("break ma", {"main", "malloc", "printf"});
        check(sym_comp.size() == 2 && sym_comp[0] == "break main" && sym_comp[1] == "break malloc",
              "command: symbol completion");

        std::ostringstream all_help;
        check(reg.print_help(all_help), "command: print_help all");
        check(all_help.str().find("context") != std::string::npos &&
                  all_help.str().find("show") != std::string::npos,
              "command: help lists Phase 6 commands");

        std::ostringstream one_help;
        check(reg.print_help(one_help, "ctx"), "command: print_help alias");
        check(one_help.str().find("context -") != std::string::npos &&
                  one_help.str().find("Usage:") != std::string::npos,
              "command: help topic details");
        check(!reg.print_help(one_help, "nonexistent_cmd"), "command: help unknown returns false");

        std::string fmt;
        const auto *x_spec = reg.resolve("x/16gx", &fmt);
        check(x_spec && x_spec->name == "x" && fmt == "16gx", "command: resolve x/16gx");
        const auto *p_spec = reg.resolve("p/x", &fmt);
        check(p_spec && p_spec->name == "print" && fmt == "x", "command: resolve p/x");
        const auto *print_spec = reg.resolve("print/d", &fmt);
        check(print_spec && print_spec->name == "print" && fmt == "d", "command: resolve print/d");
        const auto *brva_spec = reg.resolve("b*0x1234", &fmt);
        check(brva_spec && brva_spec->name == "brva" && fmt.empty(), "command: resolve b*0x1234");
        check(reg.resolve("cont", &fmt) == nullptr, "command: resolve ambiguous cont");

        check(!reg.all_bound(), "command: default registry starts unbound");
        check(!reg.bind("nonexistent_cmd", [](const command_context &) { return true; }),
              "command: bind rejects unknown name");
        for (const auto &spec : reg.specs()) {
            check(reg.bind(spec.name, [](const command_context &) { return true; }),
                  "command: bind succeeds for registered spec");
        }
        check(reg.all_bound(), "command: all_bound after binding all specs");
    }

    if (failures != 0) {
        std::cerr << failures << " unit check(s) failed\n";
        return 1;
    }

    std::cout << "unit tests passed\n";
    return 0;
}
