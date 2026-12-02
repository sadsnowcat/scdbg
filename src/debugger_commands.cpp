#include "debugger.hpp"

#include "context.hpp"
#include "expr.hpp"
#include "heap.hpp"
#include "pwn.hpp"
#include "registers.hpp"
#include "stack.hpp"
#include "utils.hpp"
#include "variables.hpp"
#include "vmmap.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace scdbg {
    namespace {
        bool looks_like_address(const std::string &s) {
            if (s.empty()) {
                return false;
            }
            if (s.size() > 1 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
                return true;
            }
            return std::isdigit(static_cast<unsigned char>(s[0])) != 0;
        }

        std::string join_args(const std::vector<std::string> &args, std::size_t start) {
            std::string result;
            for (std::size_t i = start; i < args.size(); ++i) {
                if (i > start)
                    result += ' ';
                result += args[i];
            }
            return result;
        }

        std::vector<std::string> split_command_block(const std::string &rest) {
            std::vector<std::string> lines;
            std::string item;
            bool quoted = false;
            bool escaped = false;
            for (char c : rest) {
                if (c == ';' && !quoted) {
                    if (!trim(item).empty())
                        lines.push_back(trim(item));
                    item.clear();
                } else {
                    item += c;
                    if (c == '"' && !escaped)
                        quoted = !quoted;
                }
                escaped = c == '\\' && !escaped;
            }
            if (!trim(item).empty())
                lines.push_back(trim(item));
            return lines;
        }
    } // namespace

    struct debugger_commands {
        // Execution control
        static bool cmd_file(const command_context &ctx) {
            if (ctx.args.size() != 2) {
                std::cerr << "usage: file <program>\n";
                return false;
            }
            return ctx.dbg.load_file(ctx.args[1]);
        }

        static bool cmd_run(const command_context &ctx) {
            std::vector<std::string> run_args;
            for (std::size_t i = 1; i < ctx.args.size(); ++i)
                run_args.push_back(ctx.args[i]);
            return ctx.dbg.run_program(run_args);
        }

        static bool cmd_continue(const command_context &ctx) {
            ctx.dbg.continue_execution();
            ctx.dbg.on_stop();
            return true;
        }

        static bool cmd_step(const command_context &ctx) {
            int count = 1;
            if (ctx.args.size() > 1 && (!parse_int(ctx.args[1], count) || count <= 0)) {
                std::cerr << "error: invalid count: " << ctx.args[1] << "\n";
                return false;
            }
            for (int i = 0; i < count && !ctx.dbg.is_exited(); ++i) {
                ctx.dbg.step_in();
                if (ctx.dbg.m_last_stop.type == stop_event::kind::signal ||
                    ctx.dbg.m_last_stop.type == stop_event::kind::watchpoint) {
                    break;
                }
            }
            ctx.dbg.on_stop();
            return true;
        }

        static bool cmd_stepi(const command_context &ctx) {
            int count = 1;
            if (ctx.args.size() > 1 && (!parse_int(ctx.args[1], count) || count <= 0)) {
                std::cerr << "error: invalid count: " << ctx.args[1] << "\n";
                return false;
            }
            for (int i = 0; i < count && !ctx.dbg.is_exited(); ++i) {
                ctx.dbg.single_step_instruction_with_breakpoint_check();
                if (ctx.dbg.m_last_stop.type == stop_event::kind::signal ||
                    ctx.dbg.m_last_stop.type == stop_event::kind::watchpoint) {
                    break;
                }
            }
            if (!ctx.dbg.is_exited()) {
                std::cout << "stopped at 0x" << std::hex << ctx.dbg.get_pc() << std::dec << "\n";
                try {
                    auto line_entry = ctx.dbg.get_line_entry_from_pc(ctx.dbg.get_pc());
                    if (!line_entry.file.empty()) {
                        ctx.dbg.print_source(line_entry.file, line_entry.line);
                    }
                } catch (const std::exception &) {
                    // 没有源码信息时保留地址输出即可。
                }
                ctx.dbg.on_stop();
            }
            return true;
        }

        static bool cmd_next(const command_context &ctx) {
            int count = 1;
            if (ctx.args.size() > 1 && (!parse_int(ctx.args[1], count) || count <= 0)) {
                std::cerr << "error: invalid count: " << ctx.args[1] << "\n";
                return false;
            }
            for (int i = 0; i < count && !ctx.dbg.is_exited(); ++i) {
                ctx.dbg.step_over();
                if (ctx.dbg.m_last_stop.type == stop_event::kind::signal ||
                    ctx.dbg.m_last_stop.type == stop_event::kind::watchpoint) {
                    break;
                }
            }
            ctx.dbg.on_stop();
            return true;
        }

        static bool cmd_nexti(const command_context &ctx) {
            int count = 1;
            if (ctx.args.size() > 1 && (!parse_int(ctx.args[1], count) || count <= 0)) {
                std::cerr << "error: invalid count: " << ctx.args[1] << "\n";
                return false;
            }
            for (int i = 0; i < count && !ctx.dbg.is_exited(); ++i) {
                ctx.dbg.step_over_instruction();
                if (ctx.dbg.m_last_stop.type == stop_event::kind::signal ||
                    ctx.dbg.m_last_stop.type == stop_event::kind::watchpoint) {
                    break;
                }
            }
            ctx.dbg.on_stop();
            return true;
        }

        static bool cmd_finish(const command_context &ctx) {
            ctx.dbg.step_out();
            ctx.dbg.on_stop();
            return true;
        }

        static bool cmd_detach(const command_context &ctx) {
            if (!ctx.dbg.m_target->alive()) {
                std::cerr << "error: the process is not being traced\n";
                return false;
            }
            ctx.dbg.clear_breakpoints();
            if (!ctx.dbg.m_target->detach()) {
                std::cerr << "error: PTRACE_DETACH failed: " << std::strerror(errno) << "\n";
                return false;
            }
            ctx.dbg.invalidate_frames();
            ctx.dbg.m_detached = true;
            std::cout << "Detached from process " << ctx.dbg.m_pid << ".\n";
            return true;
        }

        static bool cmd_signal(const command_context &ctx) {
            int signo = ctx.dbg.m_last_stop.signal;
            if (ctx.args.size() > 1) {
                if (!parse_int(ctx.args[1], signo) || signo <= 0 || signo >= 128) {
                    std::cerr << "error: invalid signal number: " << ctx.args[1] << "\n";
                    return false;
                }
            }
            if (signo <= 0) {
                std::cerr << "error: no signal to deliver (usage: signal <signo>)\n";
                return false;
            }
            ctx.dbg.pass_signal(signo);
            ctx.dbg.on_stop();
            return true;
        }

        // Breakpoints & watchpoints
        static bool cmd_break(const command_context &ctx) {
            if (ctx.args.size() < 2) {
                std::cerr << "usage: break <address> | <file>:<line> | <function>\n";
                return false;
            }
            if (ctx.args.size() > 2) {
                std::cerr << "error: inline breakpoint conditions are not supported; "
                             "use 'condition <id> <expression>' after setting the breakpoint\n";
                return false;
            }

            const std::string &raw_arg = ctx.args[1];
            std::string arg = raw_arg;
            bool force_address = false;
            if (!arg.empty() && arg[0] == '*') {
                // GDB 风格的 break *0x...：精确地址断点。
                force_address = true;
                arg = arg.substr(1);
                if (arg.empty()) {
                    std::cerr << "error: invalid breakpoint: " << raw_arg << "\n";
                    return false;
                }
            }

            if (force_address) {
                std::uint64_t addr = 0;
                if (!parse_u64(arg, addr)) {
                    std::cerr << "error: only 'break *<address>' is supported for '*'\n";
                    return false;
                }
                return ctx.dbg.set_breakpoint_at_address(addr);
            }

            if (looks_like_address(arg)) {
                std::uint64_t addr = 0;
                if (!parse_u64(arg, addr)) {
                    std::cerr << "error: invalid address: " << arg << "\n";
                    return false;
                }
                return ctx.dbg.set_breakpoint_at_address(addr);
            }

            const auto colon = arg.rfind(':');
            if (colon != std::string::npos) {
                if (colon == 0 || colon + 1 >= arg.size()) {
                    std::cerr << "error: invalid breakpoint: " << arg << "\n";
                    return false;
                }
                const std::string file = arg.substr(0, colon);
                int source_line = 0;
                if (!parse_int(arg.substr(colon + 1), source_line) || source_line <= 0) {
                    std::cerr << "error: invalid line number: " << arg.substr(colon + 1) << "\n";
                    return false;
                }
                return ctx.dbg.set_breakpoint_at_source_line(file,
                                                             static_cast<unsigned>(source_line));
            }

            return ctx.dbg.set_breakpoint_at_function(arg);
        }

        static bool cmd_brva(const command_context &ctx) {
            std::string value = ctx.args[0];
            if (value == "brva" || value == "breakrva") {
                if (ctx.args.size() < 2) {
                    std::cerr << "usage: brva <offset>\n";
                    return false;
                }
                value = ctx.args[1];
            }
            if (!value.empty() && value[0] == '*')
                value = value.substr(1);
            std::uint64_t offset = 0;
            if (!parse_u64(value, offset)) {
                std::cerr << "error: invalid offset: " << value << "\n";
                return false;
            }
            return ctx.dbg.set_breakpoint_at_rva(offset);
        }

        static bool cmd_watch(const command_context &ctx) {
            std::uint64_t address = 0;
            int size = 8;
            if (ctx.args.size() < 2 || ctx.args.size() > 3 ||
                !resolve_address(ctx.dbg, ctx.args[1], address) ||
                (ctx.args.size() == 3 && !parse_int(ctx.args[2], size))) {
                throw std::runtime_error("usage: " + ctx.command + " <address> [size:1|2|4|8]");
            }
            const int id = ctx.dbg.m_breakpoints.watch(address, static_cast<unsigned>(size),
                                                       ctx.command == "awatch");
            std::cout << "Set watchpoint " << id << " at " << debugger::addr_string(address)
                      << "\n";
            return true;
        }

        static bool cmd_breakpoint_ctrl(const command_context &ctx) {
            int id = 0;
            if (ctx.args.size() < 2 || !parse_int(ctx.args[1], id) || id <= 0) {
                throw std::runtime_error("usage: " + ctx.command +
                                         " <positive-breakpoint-id> [arguments]");
            }
            ctx.dbg.m_breakpoints.get(id);
            if (ctx.command == "delete" || ctx.command == "disable" || ctx.command == "enable") {
                if (ctx.args.size() != 2)
                    throw std::runtime_error("usage: " + ctx.command + " <id>");
                if (ctx.command == "delete")
                    ctx.dbg.m_breakpoints.erase(id);
                else
                    ctx.dbg.m_breakpoints.set_enabled(id, ctx.command == "enable");
                return true;
            }
            if (ctx.command == "ignore") {
                std::uint64_t count = 0;
                if (ctx.args.size() != 3 || !parse_u64(ctx.args[2], count))
                    throw std::runtime_error("usage: ignore <id> <nonnegative-count>");
                ctx.dbg.m_breakpoints.get(id).ignore_count = count;
                return true;
            }

            std::istringstream input{ctx.raw_line};
            std::string token;
            std::string rest;
            input >> token >> token;
            std::getline(input, rest);
            rest = trim(rest);
            if (ctx.command == "condition") {
                ctx.dbg.m_breakpoints.set_condition(id, rest);
            } else if (rest.empty()) {
                ctx.dbg.m_defining_commands = id;
                ctx.dbg.m_command_lines.clear();
                std::cout << "Enter breakpoint commands; end with 'end'.\n";
            } else {
                ctx.dbg.m_breakpoints.set_commands(id, split_command_block(rest));
            }
            return true;
        }

        // Inspection, registers, memory & expressions
        static bool cmd_info(const command_context &ctx) {
            if (ctx.args.size() == 2 && is_prefix(ctx.args[1], "breakpoints")) {
                ctx.dbg.m_breakpoints.print_info(std::cout);
            } else if (ctx.args.size() == 2 &&
                       (ctx.args[1] == "sharedlibrary" || ctx.args[1] == "sharedlibraries")) {
                if (!ctx.dbg.is_exited())
                    ctx.dbg.refresh_modules();
                std::cout << "Load bias          Module\n";
                for (const auto &mod : ctx.dbg.m_modules.modules())
                    std::cout << debugger::addr_string(mod->base) << " " << mod->path
                              << (mod->debug && mod->debug->available() ? " (DWARF)" : "") << "\n";
            } else if (ctx.args.size() >= 2 && ctx.args[1] == "line") {
                if (ctx.args.size() > 3)
                    throw std::runtime_error("usage: info line [runtime-address]");
                std::uint64_t pc = 0;
                if (ctx.args.size() == 3) {
                    if (!parse_u64(ctx.args[2], pc))
                        throw std::runtime_error("invalid runtime address: " + ctx.args[2]);
                } else {
                    if (ctx.dbg.is_exited())
                        throw std::runtime_error("the program is not being run");
                    pc = ctx.dbg.get_pc();
                }
                const auto location = ctx.dbg.get_line_entry_from_pc(pc);
                std::cout << "File " << location.file << ", line " << std::dec << location.line
                          << ", address " << debugger::addr_string(location.address) << "\n";
            } else {
                throw std::runtime_error(
                    "usage: info breakpoints | info sharedlibrary | info line [runtime-address]");
            }
            return true;
        }

        static bool cmd_list(const command_context &ctx) {
            if (ctx.args.size() > 2)
                throw std::runtime_error("usage: list [runtime-address]");
            auto pc = ctx.dbg.get_pc();
            if (ctx.args.size() == 2 && !parse_u64(ctx.args[1], pc))
                throw std::runtime_error("invalid runtime address: " + ctx.args[1]);
            const auto location = ctx.dbg.get_line_entry_from_pc(pc);
            if (location.file.empty())
                throw std::runtime_error("source file is unavailable");
            ctx.dbg.print_source(location.file, location.line);
            return true;
        }

        static bool cmd_register(const command_context &ctx) {
            if (ctx.args.size() < 2) {
                std::cerr << "usage: register dump | read <name> | write <name> <value>\n";
                return false;
            }
            if (is_prefix(ctx.args[1], "dump")) {
                ctx.dbg.dump_registers();
                return true;
            }
            if (is_prefix(ctx.args[1], "read")) {
                if (ctx.args.size() < 3) {
                    std::cerr << "usage: register read <name>\n";
                    return false;
                }
                reg r;
                if (!find_register(ctx.args[2], r)) {
                    std::cerr << "error: unknown register: " << ctx.args[2] << "\n";
                    return false;
                }
                std::cout << "0x" << std::hex << get_register_value(*ctx.dbg.m_target, r)
                          << std::dec << "\n";
                return true;
            }
            if (is_prefix(ctx.args[1], "write")) {
                if (ctx.args.size() < 4) {
                    std::cerr << "usage: register write <name> <value>\n";
                    return false;
                }
                reg r;
                if (!find_register(ctx.args[2], r)) {
                    std::cerr << "error: unknown register: " << ctx.args[2] << "\n";
                    return false;
                }
                std::uint64_t value = 0;
                if (!parse_u64(ctx.args[3], value)) {
                    std::cerr << "error: invalid value: " << ctx.args[3] << "\n";
                    return false;
                }
                ctx.dbg.invalidate_frames();
                if (!set_register_value(*ctx.dbg.m_target, r, value)) {
                    std::cerr << "error: failed to write register " << ctx.args[2] << "\n";
                    return false;
                }
                return true;
            }
            std::cerr << "error: unknown register subcommand: " << ctx.args[1] << "\n";
            return false;
        }

        static bool cmd_memory(const command_context &ctx) {
            if (ctx.args.size() < 3) {
                std::cerr << "usage: memory read <address> | memory write <address> <value>\n";
                return false;
            }
            if (is_prefix(ctx.args[1], "read")) {
                std::uint64_t addr = 0;
                if (!parse_u64(ctx.args[2], addr)) {
                    std::cerr << "error: invalid address: " << ctx.args[2] << "\n";
                    return false;
                }
                std::uint64_t value = 0;
                if (!ctx.dbg.try_read_memory(addr, value)) {
                    std::cerr << "error: cannot read memory at " << debugger::addr_string(addr)
                              << "\n";
                    return false;
                }
                std::cout << "0x" << std::hex << value << std::dec << "\n";
                return true;
            }
            if (is_prefix(ctx.args[1], "write")) {
                if (ctx.args.size() < 4) {
                    std::cerr << "usage: memory write <address> <value>\n";
                    return false;
                }
                std::uint64_t addr = 0;
                std::uint64_t value = 0;
                if (!parse_u64(ctx.args[2], addr)) {
                    std::cerr << "error: invalid address: " << ctx.args[2] << "\n";
                    return false;
                }
                if (!parse_u64(ctx.args[3], value)) {
                    std::cerr << "error: invalid value: " << ctx.args[3] << "\n";
                    return false;
                }
                ctx.dbg.write_memory(addr, value);
                return true;
            }
            std::cerr << "error: unknown memory subcommand: " << ctx.args[1] << "\n";
            return false;
        }

        static bool cmd_print(const command_context &ctx) {
            if (ctx.args.size() < 2) {
                std::cerr << "usage: p/<fmt> <expression> (fmt: x, d, u, c, s)\n";
                return false;
            }
            const char format = ctx.format_spec.empty() ? 0 : ctx.format_spec[0];
            print_expression(ctx.dbg, join_args(ctx.args, 1), format);
            return true;
        }

        static bool cmd_ptype(const command_context &ctx) {
            if (ctx.args.size() < 2) {
                std::cerr << "usage: ptype <expression|type>\n";
                return false;
            }
            print_type_expression(ctx.dbg, join_args(ctx.args, 1));
            return true;
        }

        static bool cmd_variables(const command_context &ctx) {
            print_variables(ctx.dbg);
            return true;
        }

        static bool cmd_symbol(const command_context &ctx) {
            if (ctx.args.size() < 2) {
                std::cerr << "usage: symbol <name>\n";
                return false;
            }
            auto syms = ctx.dbg.lookup_symbol(ctx.args[1]);
            if (syms.empty()) {
                std::cerr << "error: no symbol named '" << ctx.args[1] << "'\n";
                return false;
            }
            for (const auto &s : syms) {
                std::cout << s.name << ' ' << to_string(s.type) << " 0x" << std::hex << s.addr
                          << std::dec;
                if (!s.module.empty()) {
                    std::cout << "  " << s.module;
                }
                std::cout << "\n";
            }
            return true;
        }

        static bool cmd_backtrace(const command_context &ctx) {
            ctx.dbg.print_backtrace();
            return true;
        }

        static bool cmd_frames(const command_context &ctx) {
            print_frames(ctx.dbg);
            return true;
        }

        static bool cmd_vmmap(const command_context &ctx) {
            print_vmmap(ctx.dbg.m_pid, ctx.dbg.get_pc(), ctx.dbg.m_config.color);
            return true;
        }

        // pwn, disassembly & heap views
        static bool cmd_examine(const command_context &ctx) {
            if (ctx.args.size() < 2) {
                std::cerr << "usage: x/<count><size><format> <address>\n";
                return false;
            }
            print_examine(ctx.dbg, ctx.format_spec, ctx.args[1]);
            return true;
        }

        static bool cmd_stack(const command_context &ctx) {
            int count = 16;
            if (ctx.args.size() > 1 && (!parse_int(ctx.args[1], count) || count <= 0)) {
                std::cerr << "error: invalid count: " << ctx.args[1] << "\n";
                return false;
            }
            print_stack(ctx.dbg, count);
            return true;
        }

        static bool cmd_tele(const command_context &ctx) {
            if (ctx.args.size() < 2) {
                std::cerr << "usage: tele <address> [count]\n";
                return false;
            }
            std::uint64_t addr = 0;
            if (!resolve_address(ctx.dbg, ctx.args[1], addr)) {
                std::cerr << "error: invalid address: " << ctx.args[1] << "\n";
                return false;
            }
            int count = 16;
            if (ctx.args.size() > 2) {
                if (!parse_int(ctx.args[2], count) || count <= 0) {
                    std::cerr << "error: invalid count: " << ctx.args[2] << "\n";
                    return false;
                }
                count = std::min(count, 4096);
            }
            print_telescope(ctx.dbg, addr, count);
            return true;
        }

        static bool cmd_nearpc(const command_context &ctx) {
            int count = 10;
            std::string address;
            std::size_t index = 1;
            if (index < ctx.args.size()) {
                int value = 0;
                if (parse_int(ctx.args[index], value) && value > 0 && value <= 4096) {
                    count = value;
                    ++index;
                } else {
                    address = ctx.args[index];
                    ++index;
                }
            }
            if (index < ctx.args.size()) {
                if (!parse_int(ctx.args[index], count) || count <= 0) {
                    std::cerr << "error: invalid count: " << ctx.args[index] << "\n";
                    return false;
                }
                count = std::min(count, 4096);
            }
            print_nearpc(ctx.dbg, count, address);
            return true;
        }

        static bool cmd_disassemble(const command_context &ctx) {
            std::string target;
            int count = 20;
            if (ctx.args.size() > 1) {
                target = ctx.args[1];
            }
            if (ctx.args.size() > 2) {
                if (!parse_int(ctx.args[2], count) || count <= 0) {
                    std::cerr << "error: invalid count: " << ctx.args[2] << "\n";
                    return false;
                }
                count = std::min(count, 4096);
            }
            print_disassemble(ctx.dbg, target, count);
            return true;
        }

        static bool cmd_search(const command_context &ctx) {
            if (ctx.args.size() < 2) {
                std::cerr << "usage: search <value> | search \"string\"\n";
                return false;
            }
            search_memory(ctx.dbg, join_args(ctx.args, 1));
            return true;
        }

        static bool cmd_got(const command_context &ctx) {
            print_got(ctx.dbg);
            return true;
        }

        static bool cmd_plt(const command_context &ctx) {
            if (!ctx.dbg.has_file()) {
                std::cerr << "error: no executable file specified\n";
                return false;
            }
            print_plt(ctx.dbg);
            return true;
        }

        static bool cmd_checksec(const command_context &ctx) {
            if (!ctx.dbg.has_file()) {
                std::cerr << "error: no executable file specified\n";
                return false;
            }
            print_checksec(ctx.dbg);
            return true;
        }

        static bool cmd_pie(const command_context &ctx) {
            ctx.dbg.print_pie();
            return true;
        }

        static bool cmd_libc(const command_context &ctx) {
            ctx.dbg.print_libc();
            return true;
        }

        static bool cmd_canary(const command_context &ctx) {
            ctx.dbg.print_canary();
            return true;
        }

        static bool cmd_errno(const command_context &ctx) {
            print_errno(ctx.dbg);
            return true;
        }

        static bool cmd_heap(const command_context &ctx) {
            int count = 64;
            if (ctx.args.size() > 1 && (!parse_int(ctx.args[1], count) || count <= 0)) {
                std::cerr << "error: invalid count: " << ctx.args[1] << "\n";
                return false;
            }
            print_heap(ctx.dbg, count);
            return true;
        }

        static bool cmd_tcache(const command_context &ctx) {
            print_tcache(ctx.dbg);
            return true;
        }

        static bool cmd_bins(const command_context &ctx) {
            print_bins(ctx.dbg);
            return true;
        }

        static bool cmd_vis(const command_context &ctx) {
            int count = 8;
            if (ctx.args.size() > 1 && (!parse_int(ctx.args[1], count) || count <= 0)) {
                std::cerr << "error: invalid count: " << ctx.args[1] << "\n";
                return false;
            }
            print_vis_heap_chunks(ctx.dbg, count);
            return true;
        }

        // Settings & session
        static bool cmd_set(const command_context &ctx) {
            const bool is_set_option = ctx.args.size() >= 2 && is_setting_keyword(ctx.args[1]) &&
                                       (ctx.args.size() < 3 || ctx.args[2] != "=");
            if (is_set_option)
                return ctx.dbg.configure_setting(ctx.args);
            if (ctx.dbg.is_exited()) {
                std::cerr << "The program is not being run.\n";
                return false;
            }
            std::string rest = trim(ctx.raw_line);
            const auto space = rest.find_first_of(" \t");
            rest = space == std::string::npos ? "" : trim(rest.substr(space + 1));
            if (rest.empty()) {
                std::cerr << "usage: set <lvalue> = <expression> | set <option> <value>\n";
                return false;
            }
            std::string error;
            if (!assign_expression(ctx.dbg, rest, error)) {
                std::cerr << "error: " << error << "\n";
                return false;
            }
            return true;
        }

        static bool cmd_show(const command_context &ctx) {
            if (ctx.args.size() > 2) {
                std::cerr << "usage: show [context|context-sections|color|prompt|logging]\n";
                return false;
            }
            const std::string option = ctx.args.size() == 2 ? ctx.args[1] : "";
            if (!option.empty() && !is_setting_keyword(option)) {
                std::cerr << "error: unknown setting '" << option << "'\n";
                return false;
            }
            print_config(ctx.dbg.m_config, std::cout, option);
            return true;
        }

        static bool cmd_context(const command_context &ctx) {
            std::vector<std::string> sections;
            for (std::size_t i = 1; i < ctx.args.size(); ++i) {
                if (!is_valid_context_section(ctx.args[i])) {
                    std::cerr << "error: unknown context section '" << ctx.args[i] << "'\n";
                    return false;
                }
                sections.push_back(ctx.args[i]);
            }
            print_context(ctx.dbg, ctx.dbg.m_config, sections);
            return true;
        }

        static bool cmd_source(const command_context &ctx) {
            if (ctx.args.size() != 2) {
                std::cerr << "usage: source <file>\n";
                return false;
            }
            return ctx.dbg.source_file(ctx.args[1]);
        }

        static bool cmd_help(const command_context &ctx) {
            if (ctx.args.size() > 2) {
                std::cerr << "usage: help [command]\n";
                return false;
            }
            const std::string topic = ctx.args.size() == 2 ? ctx.args[1] : "";
            if (!ctx.dbg.m_commands.print_help(std::cout, topic)) {
                std::cerr << "error: unknown command '" << topic << "'\n";
                return false;
            }
            return true;
        }

        static bool cmd_quit(const command_context &ctx) {
            ctx.dbg.m_quit = true;
            return true;
        }
    };

    void register_debugger_commands(command_registry &reg) {
        auto bind_cmd = [&reg](const char *name, command_handler fn) {
            if (!reg.bind(name, std::move(fn))) {
                throw std::logic_error(std::string("failed to bind command '") + name + "'");
            }
        };

        bind_cmd("file", debugger_commands::cmd_file);
        bind_cmd("run", debugger_commands::cmd_run);
        bind_cmd("continue", debugger_commands::cmd_continue);
        bind_cmd("break", debugger_commands::cmd_break);
        bind_cmd("brva", debugger_commands::cmd_brva);
        bind_cmd("info", debugger_commands::cmd_info);
        bind_cmd("list", debugger_commands::cmd_list);
        bind_cmd("delete", debugger_commands::cmd_breakpoint_ctrl);
        bind_cmd("disable", debugger_commands::cmd_breakpoint_ctrl);
        bind_cmd("enable", debugger_commands::cmd_breakpoint_ctrl);
        bind_cmd("ignore", debugger_commands::cmd_breakpoint_ctrl);
        bind_cmd("condition", debugger_commands::cmd_breakpoint_ctrl);
        bind_cmd("commands", debugger_commands::cmd_breakpoint_ctrl);
        bind_cmd("watch", debugger_commands::cmd_watch);
        bind_cmd("awatch", debugger_commands::cmd_watch);
        bind_cmd("step", debugger_commands::cmd_step);
        bind_cmd("stepi", debugger_commands::cmd_stepi);
        bind_cmd("next", debugger_commands::cmd_next);
        bind_cmd("nexti", debugger_commands::cmd_nexti);
        bind_cmd("finish", debugger_commands::cmd_finish);
        bind_cmd("register", debugger_commands::cmd_register);
        bind_cmd("memory", debugger_commands::cmd_memory);
        bind_cmd("vmmap", debugger_commands::cmd_vmmap);
        bind_cmd("symbol", debugger_commands::cmd_symbol);
        bind_cmd("backtrace", debugger_commands::cmd_backtrace);
        bind_cmd("variables", debugger_commands::cmd_variables);
        bind_cmd("print", debugger_commands::cmd_print);
        bind_cmd("ptype", debugger_commands::cmd_ptype);
        bind_cmd("set", debugger_commands::cmd_set);
        bind_cmd("show", debugger_commands::cmd_show);
        bind_cmd("context", debugger_commands::cmd_context);
        bind_cmd("frames", debugger_commands::cmd_frames);
        bind_cmd("stack", debugger_commands::cmd_stack);
        bind_cmd("tele", debugger_commands::cmd_tele);
        bind_cmd("x", debugger_commands::cmd_examine);
        bind_cmd("search", debugger_commands::cmd_search);
        bind_cmd("nearpc", debugger_commands::cmd_nearpc);
        bind_cmd("disassemble", debugger_commands::cmd_disassemble);
        bind_cmd("got", debugger_commands::cmd_got);
        bind_cmd("plt", debugger_commands::cmd_plt);
        bind_cmd("checksec", debugger_commands::cmd_checksec);
        bind_cmd("pie", debugger_commands::cmd_pie);
        bind_cmd("libc", debugger_commands::cmd_libc);
        bind_cmd("canary", debugger_commands::cmd_canary);
        bind_cmd("errno", debugger_commands::cmd_errno);
        bind_cmd("heap", debugger_commands::cmd_heap);
        bind_cmd("tcache", debugger_commands::cmd_tcache);
        bind_cmd("bins", debugger_commands::cmd_bins);
        bind_cmd("vis", debugger_commands::cmd_vis);
        bind_cmd("source", debugger_commands::cmd_source);
        bind_cmd("detach", debugger_commands::cmd_detach);
        bind_cmd("signal", debugger_commands::cmd_signal);
        bind_cmd("help", debugger_commands::cmd_help);
        bind_cmd("quit", debugger_commands::cmd_quit);
    }
} // namespace scdbg
