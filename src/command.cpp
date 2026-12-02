#include "command.hpp"

#include "utils.hpp"

#include <algorithm>
#include <iomanip>
#include <ostream>
#include <set>

namespace scdbg {
    namespace {
        bool starts_with(const std::string &text, const std::string &prefix) {
            return text.size() >= prefix.size() && text.compare(0, prefix.size(), prefix) == 0;
        }
    } // namespace

    void command_registry::add(command_spec spec) {
        m_specs.push_back(std::move(spec));
    }

    bool command_registry::bind(const std::string &name, command_handler handler) {
        for (auto &spec : m_specs) {
            if (spec.name == name) {
                spec.handler = std::move(handler);
                return true;
            }
        }
        return false;
    }

    bool command_registry::all_bound() const {
        for (const auto &spec : m_specs) {
            if (!spec.handler)
                return false;
        }
        return true;
    }

    const command_spec *command_registry::find(const std::string &token) const {
        if (token.empty())
            return nullptr;
        for (const auto &spec : m_specs) {
            if (spec.name == token)
                return &spec;
        }
        for (const auto &spec : m_specs) {
            for (const auto &alias : spec.aliases) {
                if (alias == token)
                    return &spec;
            }
        }
        const command_spec *prefix_match = nullptr;
        for (const auto &spec : m_specs) {
            if (starts_with(spec.name, token)) {
                if (prefix_match)
                    return nullptr; // ambiguous prefix
                prefix_match = &spec;
            }
        }
        return prefix_match;
    }

    const command_spec *command_registry::resolve(const std::string &token,
                                                  std::string *format_spec) const {
        if (format_spec)
            format_spec->clear();
        if (token.empty())
            return nullptr;
        if (token.rfind("x/", 0) == 0) {
            if (format_spec)
                *format_spec = token.substr(2);
            return find("x");
        }
        if (token.rfind("p/", 0) == 0) {
            if (format_spec)
                *format_spec = token.substr(2);
            return find("print");
        }
        if (token.rfind("print/", 0) == 0) {
            if (format_spec)
                *format_spec = token.substr(6);
            return find("print");
        }
        if (token.rfind("b*0x", 0) == 0 || token.rfind("b*0X", 0) == 0) {
            return find("brva");
        }
        return find(token);
    }

    std::string command_registry::resolve_name(const std::string &token) const {
        if (const auto *spec = find(token))
            return spec->name;
        return token;
    }

    bool command_registry::allowed_when_exited(const std::string &token) const {
        if (const auto *spec = find(token))
            return spec->allow_exited;
        return false;
    }

    std::vector<std::string>
    command_registry::complete(const std::string &line,
                               const std::vector<std::string> &symbols) const {
        std::vector<std::string> results;
        const auto first_non_ws = line.find_first_not_of(" \t");
        if (first_non_ws == std::string::npos) {
            for (const auto &spec : m_specs)
                results.push_back(spec.name);
            std::sort(results.begin(), results.end());
            return results;
        }

        const std::string trimmed_left = line.substr(first_non_ws);
        const auto space = trimmed_left.find_first_of(" \t");
        if (space == std::string::npos) {
            std::set<std::string> unique;
            for (const auto &spec : m_specs) {
                if (starts_with(spec.name, trimmed_left))
                    unique.insert(spec.name);
                for (const auto &alias : spec.aliases) {
                    if (starts_with(alias, trimmed_left))
                        unique.insert(alias);
                }
            }
            results.assign(unique.begin(), unique.end());
            return results;
        }

        const std::string cmd_token = trimmed_left.substr(0, space);
        const auto *spec = find(cmd_token);
        if (!spec)
            return results;

        const auto arg_start = trimmed_left.find_first_not_of(" \t", space);
        const std::string arg_prefix =
            arg_start == std::string::npos ? "" : trimmed_left.substr(arg_start);
        // Only complete the first argument token.
        if (arg_prefix.find_first_of(" \t") != std::string::npos)
            return results;

        const std::string head = line.substr(0, first_non_ws + space) + " ";
        std::set<std::string> unique;
        if (!spec->subcommands.empty()) {
            for (const auto &sub : spec->subcommands) {
                if (starts_with(sub, arg_prefix))
                    unique.insert(head + sub);
            }
        }
        if (spec->completes_symbols && !symbols.empty()) {
            for (const auto &sym : symbols) {
                if (starts_with(sym, arg_prefix))
                    unique.insert(head + sym);
            }
        }
        results.assign(unique.begin(), unique.end());
        return results;
    }

    bool command_registry::print_help(std::ostream &out, const std::string &topic) const {
        if (!topic.empty()) {
            const auto *spec = find(topic);
            if (!spec)
                return false;
            out << spec->name << " - " << spec->summary << "\n";
            out << "Usage: " << spec->usage << "\n";
            if (!spec->aliases.empty()) {
                out << "Aliases: ";
                for (std::size_t i = 0; i < spec->aliases.size(); ++i) {
                    if (i)
                        out << ", ";
                    out << spec->aliases[i];
                }
                out << "\n";
            }
            if (!spec->subcommands.empty()) {
                out << "Subcommands: ";
                for (std::size_t i = 0; i < spec->subcommands.size(); ++i) {
                    if (i)
                        out << ", ";
                    out << spec->subcommands[i];
                }
                out << "\n";
            }
            return true;
        }

        out << "Commands:\n";
        for (const auto &spec : m_specs) {
            std::string label = spec.usage.empty() ? spec.name : spec.usage;
            if (!spec.aliases.empty()) {
                label += " (";
                for (std::size_t i = 0; i < spec.aliases.size(); ++i) {
                    if (i)
                        label += ", ";
                    label += spec.aliases[i];
                }
                label += ")";
            }
            out << "  " << std::left << std::setw(44) << label << " " << spec.summary << "\n";
        }
        out << "Use 'help <command>' for details.\n";
        return true;
    }

    command_registry default_command_registry() {
        command_registry reg;
        reg.add({"file",
                 {},
                 "file <program>",
                 "Load an executable file for debugging",
                 {},
                 true,
                 false});
        reg.add({"run",
                 {"r"},
                 "run [args...]",
                 "Start or restart the loaded program",
                 {},
                 true,
                 false});
        reg.add({"continue",
                 {"c"},
                 "continue",
                 "Continue execution until breakpoint, signal, or exit",
                 {},
                 false,
                 false});
        reg.add({"break",
                 {"b"},
                 "break <addr|*addr|func|file:line>",
                 "Set a software breakpoint",
                 {},
                 true,
                 true});
        reg.add({"brva",
                 {"breakrva"},
                 "brva <offset>",
                 "Set a breakpoint at PIE base + offset",
                 {},
                 true,
                 false});
        reg.add({"info",
                 {},
                 "info breakpoints | info sharedlibrary | info line [addr]",
                 "Inspect breakpoints, loaded modules, or source line",
                 {"breakpoints", "sharedlibrary", "line"},
                 true,
                 false});
        reg.add({"list",
                 {"l"},
                 "list [runtime-address]",
                 "Show source lines around PC or runtime address",
                 {},
                 false,
                 false});
        reg.add({"delete",
                 {"d"},
                 "delete <id>",
                 "Remove a breakpoint or watchpoint",
                 {},
                 true,
                 false});
        reg.add({"disable",
                 {},
                 "disable <id>",
                 "Disable a breakpoint or watchpoint",
                 {},
                 true,
                 false});
        reg.add(
            {"enable", {}, "enable <id>", "Enable a breakpoint or watchpoint", {}, true, false});
        reg.add({"ignore",
                 {},
                 "ignore <id> <count>",
                 "Ignore the next N hits of a breakpoint",
                 {},
                 true,
                 false});
        reg.add({"condition",
                 {},
                 "condition <id> [expr]",
                 "Set or clear a breakpoint condition expression",
                 {},
                 true,
                 false});
        reg.add({"commands",
                 {},
                 "commands <id> [cmd; ...]",
                 "Attach actions to a breakpoint (silent / printf / continue)",
                 {},
                 true,
                 false});
        reg.add({"watch",
                 {},
                 "watch <addr> [size]",
                 "Set a hardware write watchpoint (1/2/4/8 bytes)",
                 {},
                 false,
                 false});
        reg.add({"awatch",
                 {},
                 "awatch <addr> [size]",
                 "Set a hardware read/write watchpoint (1/2/4/8 bytes)",
                 {},
                 false,
                 false});
        reg.add({"step",
                 {"s"},
                 "step [count]",
                 "Step in (source line, or instruction when no debug info)",
                 {},
                 false,
                 false});
        reg.add({"stepi",
                 {"si"},
                 "stepi [count]",
                 "Single-step one or more machine instructions",
                 {},
                 false,
                 false});
        reg.add({"next",
                 {"n"},
                 "next [count]",
                 "Step over calls (source line, or instruction when no debug info)",
                 {},
                 false,
                 false});
        reg.add({"nexti",
                 {"ni"},
                 "nexti [count]",
                 "Instruction-level step over calls",
                 {},
                 false,
                 false});
        reg.add(
            {"finish", {"fin"}, "finish", "Step out of the current function", {}, false, false});
        reg.add({"register",
                 {"reg"},
                 "register dump | read <reg> | write <reg> <value>",
                 "Inspect or modify CPU registers",
                 {"dump", "read", "write"},
                 false,
                 false});
        reg.add({"memory",
                 {"mem"},
                 "memory read <addr> | write <addr> <value>",
                 "Read or write 8 bytes of target memory",
                 {"read", "write"},
                 false,
                 false});
        reg.add({"vmmap",
                 {},
                 "vmmap",
                 "Show /proc/<pid>/maps with current PC marker",
                 {},
                 false,
                 false});
        reg.add({"symbol",
                 {"sym"},
                 "symbol <name>",
                 "Look up a symbol across loaded modules",
                 {},
                 true,
                 true});
        reg.add({"backtrace",
                 {"bt"},
                 "backtrace",
                 "Unwind and print call stack (CFI / fallback)",
                 {},
                 false,
                 false});
        reg.add({"variables",
                 {"vars", "v"},
                 "variables",
                 "Show local variables in the current scope",
                 {},
                 false,
                 false});
        reg.add({"print",
                 {"p"},
                 "p[/x|d|u|c|s] <expr>",
                 "Evaluate and print a C-like expression",
                 {},
                 false,
                 false});
        reg.add({"ptype",
                 {},
                 "ptype <expr|type>",
                 "Print the type declaration of a value or type",
                 {},
                 false,
                 false});
        reg.add({"set",
                 {},
                 "set <lvalue> = <expr> | set <option> <value>",
                 "Assign a target value or configure debugger settings",
                 {"context", "context-clear", "context-sections", "color", "prompt", "logging"},
                 true,
                 false});
        reg.add({"show",
                 {},
                 "show [context|context-clear|context-sections|color|prompt|logging]",
                 "Display current debugger settings",
                 {"context", "context-clear", "context-sections", "color", "prompt", "logging"},
                 true,
                 false});
        reg.add({"context",
                 {"ctx"},
                 "context [regs|disasm|source|stack|backtrace ...]",
                 "Render the pwndbg-style register/disasm/source/stack/bt panel",
                 {"regs", "disasm", "source", "stack", "backtrace"},
                 false,
                 false});
        reg.add({"frames",
                 {},
                 "frames",
                 "Detailed per-frame CFI, inline, and local view",
                 {},
                 false,
                 false});
        reg.add({"stack",
                 {"sta"},
                 "stack [count]",
                 "pwndbg-style stack telescope dump (default 16)",
                 {},
                 false,
                 false});
        reg.add({"tele",
                 {"telescope"},
                 "tele <expr> [count]",
                 "Telescope memory from any address/expression",
                 {},
                 false,
                 false});
        reg.add({"x",
                 {},
                 "x/<n><b|h|w|g><x|d|u|o|t|c|s|i> <expr>",
                 "Examine memory or disassemble instructions",
                 {},
                 false,
                 false});
        reg.add({"search",
                 {"find"},
                 "search <value|\"string\">",
                 "Search readable memory for a value or string",
                 {},
                 false,
                 false});
        reg.add({"nearpc",
                 {"np"},
                 "nearpc [count] [addr|symbol]",
                 "Disassemble around PC or target address",
                 {},
                 false,
                 true});
        reg.add({"disassemble",
                 {"disas"},
                 "disassemble [addr|symbol] [count]",
                 "Disassemble instructions from an address or function",
                 {},
                 false,
                 true});
        reg.add({"got", {}, "got", "Show GOT entries and resolved addresses", {}, false, false});
        reg.add({"plt", {}, "plt", "Show PLT stubs", {}, true, false});
        reg.add({"checksec",
                 {},
                 "checksec",
                 "Show PIE / NX / RELRO / Canary / Fortify mitigations",
                 {},
                 true,
                 false});
        reg.add({"pie", {}, "pie", "Show main executable PIE load base", {}, false, false});
        reg.add({"libc", {}, "libc", "Show loaded libc base and path", {}, false, false});
        reg.add({"canary", {}, "canary", "Read the stack canary from fs:0x28", {}, false, false});
        reg.add({"errno", {}, "errno", "Read thread-local errno from libc TLS", {}, false, false});
        reg.add(
            {"heap", {}, "heap [count]", "Walk and summarize glibc heap chunks", {}, false, false});
        reg.add({"tcache",
                 {},
                 "tcache",
                 "Inspect glibc tcache_perthread_struct and safe-linked chains",
                 {},
                 false,
                 false});
        reg.add({"bins",
                 {},
                 "bins",
                 "Inspect tcachebins and arena free bins (unsorted/small/large)",
                 {},
                 false,
                 false});
        reg.add({"vis",
                 {"vis_heap_chunks", "vis-heap-chunks"},
                 "vis [count]",
                 "Visual hex/ASCII dump of glibc heap chunks",
                 {},
                 false,
                 false});
        reg.add({"source",
                 {},
                 "source <file>",
                 "Execute debugger commands from a script file",
                 {},
                 true,
                 false});
        reg.add({"detach", {}, "detach", "Detach from the inferior process", {}, false, false});
        reg.add({"signal",
                 {},
                 "signal [signo]",
                 "Continue and deliver a signal to the inferior",
                 {},
                 false,
                 false});
        reg.add({"help",
                 {"h"},
                 "help [command]",
                 "Show command list or detailed help for one command",
                 {},
                 true,
                 false});
        reg.add({"quit", {"q"}, "quit", "Quit scdbg (Ctrl-D also works)", {}, true, false});
        return reg;
    }
} // namespace scdbg
