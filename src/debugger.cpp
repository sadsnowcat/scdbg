#include "debugger.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <cxxabi.h>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits.h>
#include <linenoise.h>
#include <sstream>
#include <stdexcept>
#include <sys/ptrace.h>
#include <unistd.h>

#include "disasm.hpp"
#include "expr.hpp"
#include "maps.hpp"
#include "registers.hpp"
#include "utils.hpp"

namespace scdbg {
    namespace {
        std::string demangle(const std::string &name) {
            if (name.compare(0, 2, "_Z") != 0)
                return name;
            int status = 0;
            std::unique_ptr<char, decltype(&std::free)> result{
                abi::__cxa_demangle(name.c_str(), nullptr, nullptr, &status), &std::free};
            return status == 0 && result ? result.get() : name;
        }

        debugger *g_completion_debugger = nullptr;

        void completion_callback(const char *buf, linenoiseCompletions *lc) {
            if (!g_completion_debugger || !buf)
                return;
            for (const auto &candidate : g_completion_debugger->complete_line(buf))
                linenoiseAddCompletion(lc, candidate.c_str());
        }

        class tee_streambuf : public std::streambuf {
        public:
            tee_streambuf(std::streambuf *primary, std::streambuf *secondary)
                : m_primary{primary}, m_secondary{secondary} {}

        protected:
            int overflow(int c) override {
                if (c == EOF)
                    return !EOF;
                const int r1 = m_primary ? m_primary->sputc(static_cast<char>(c)) : c;
                const int r2 = m_secondary ? m_secondary->sputc(static_cast<char>(c)) : c;
                return (r1 == EOF || r2 == EOF) ? EOF : c;
            }

            int sync() override {
                const int r1 = m_primary ? m_primary->pubsync() : 0;
                const int r2 = m_secondary ? m_secondary->pubsync() : 0;
                return (r1 == 0 && r2 == 0) ? 0 : -1;
            }

        private:
            std::streambuf *m_primary;
            std::streambuf *m_secondary;
        };

        bool parse_bool_toggle(const std::string &text, bool &out) {
            if (text == "on" || text == "true" || text == "1") {
                out = true;
                return true;
            }
            if (text == "off" || text == "false" || text == "0") {
                out = false;
                return true;
            }
            return false;
        }
    } // namespace

    std::string debugger::addr_string(std::uint64_t addr) {
        std::ostringstream os;
        os << "0x" << std::hex << addr;
        return os.str();
    }

    struct debugger::log_sink {
        std::ofstream file;
        std::streambuf *original{nullptr};
        std::unique_ptr<tee_streambuf> tee;

        ~log_sink() {
            if (original) {
                std::cout.flush();
                std::cout.rdbuf(original);
            }
        }
    };

    debugger::debugger(std::string prog_name, std::unique_ptr<target> t, bool attached,
                       std::vector<std::string> program_args)
        : m_prog_name{std::move(prog_name)}, m_program_args{std::move(program_args)},
          m_target{std::move(t)}, m_pid{m_target ? m_target->pid() : -1},
          m_breakpoints{m_target.get()}, m_attached{attached}, m_exited{!m_target},
          m_commands{default_command_registry()} {
        register_debugger_commands(m_commands);
        if (!m_commands.all_bound()) {
            throw std::logic_error("command registry has unbound commands");
        }

        if (!m_prog_name.empty()) {
            m_elf = elf_image::open(m_prog_name);

            try {
                m_debug = std::make_shared<debug_info>(m_prog_name);
                if (!m_debug->available())
                    std::cout << "No DWARF debug information; running in address-only mode.\n";
            } catch (const std::exception &e) {
                std::cerr << "warning: failed to parse DWARF debug information: " << e.what()
                          << "\n         Source-level features are disabled.\n";
            }
        }
    }

    bool debugger::load_file(const std::string &path) {
        if (path.empty()) {
            std::cerr << "usage: file <program>\n";
            return false;
        }
        elf_image new_elf;
        try {
            new_elf = elf_image::open(path);
        } catch (const std::exception &e) {
            std::cerr << "error: cannot load '" << path << "': " << e.what() << "\n";
            return false;
        }

        terminate_inferior();
        m_target.reset();
        m_pid = -1;
        if (m_pid_hook)
            m_pid_hook(-1, false);
        m_attached = false;
        m_detached = false;
        m_exited = true;
        m_started = false;
        m_load_address = 0;
        m_modules = address_space{};
        m_breakpoints.set_target(nullptr);
        clear_breakpoints();
        m_config.has_prev_regs = false;

        m_prog_name = path;
        m_program_args.clear();
        m_elf = std::move(new_elf);
        m_debug.reset();

        std::cout << "Reading symbols from " << m_prog_name << "...\n";
        try {
            m_debug = std::make_shared<debug_info>(m_prog_name);
            if (!m_debug->available())
                std::cout << "No DWARF debug information; running in address-only mode.\n";
        } catch (const std::exception &e) {
            std::cerr << "warning: failed to parse DWARF debug information: " << e.what()
                      << "\n         Source-level features are disabled.\n";
        }
        return true;
    }

    bool debugger::run_program(const std::vector<std::string> &args) {
        if (m_prog_name.empty()) {
            std::cerr << "error: no executable file specified. Use 'file <program>' first.\n";
            return false;
        }
        if (!args.empty()) {
            m_program_args = args;
        }

        if (!is_exited()) {
            terminate_inferior();
        }

        m_breakpoints.detach_locations_for_restart();
        m_loader_breakpoint = 0;
        m_target.reset();
        m_pid = -1;
        m_attached = false;
        m_detached = false;
        m_exited = false;
        m_started = false;
        m_load_address = 0;
        m_modules = address_space{};
        invalidate_frames();
        m_config.has_prev_regs = false;

        std::vector<std::string> target_args;
        target_args.push_back(m_prog_name);
        for (const auto &a : m_program_args)
            target_args.push_back(a);

        std::vector<char *> target_argv;
        target_argv.reserve(target_args.size() + 1);
        for (auto &a : target_args)
            target_argv.push_back(const_cast<char *>(a.c_str()));
        target_argv.push_back(nullptr);

        const pid_t pid = fork();
        if (pid == 0) {
            if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) == -1) {
                std::perror("ptrace");
                _exit(127);
            }
            execvp(m_prog_name.c_str(), target_argv.data());
            std::perror(("cannot execute " + m_prog_name).c_str());
            _exit(127);
        }
        if (pid < 0) {
            std::perror("fork");
            m_exited = true;
            return false;
        }

        m_target = std::unique_ptr<target>(new ptrace_target(pid));
        m_pid = pid;
        if (m_pid_hook)
            m_pid_hook(pid, false);

        std::cout << "Starting program: " << m_prog_name;
        for (const auto &a : m_program_args)
            std::cout << ' ' << a;
        std::cout << "\nStarted debugging process " << pid << "\n";

        m_breakpoints.set_target(m_target.get());
        start();
        if (!is_exited()) {
            resolve_pending_breakpoints();
            ensure_loader_breakpoint();
            continue_execution();
            on_stop();
        }
        return true;
    }

    debugger::~debugger() {
        m_log_sink.reset();
        try {
            terminate_inferior();
        } catch (const std::exception &e) {
            std::cerr << "warning: target cleanup failed: " << e.what() << "\n";
        }
    }

    void debugger::terminate_inferior() {
        invalidate_frames();
        if (m_exited || m_detached || !m_target || !m_target->alive()) {
            return;
        }
        if (m_attached) {
            clear_breakpoints();
            m_target->detach();
        } else {
            m_target->kill();
        }
        m_exited = true;
    }

    void debugger::clear_breakpoints() {
        m_breakpoints.clear();
        m_loader_breakpoint = 0;
    }

    void debugger::start() {
        wait_for_signal();
        if (is_exited()) {
            return;
        }
        m_started = true;
        initialise_load_address();
        refresh_modules();
        if (!m_attached) {
            m_target->set_exitkill();
        }
    }

    std::string debugger::prompt_string() const {
        if (!m_config.status_prompt)
            return "scdbg> ";
        if (m_detached)
            return "(scdbg) [detached] ";
        if (!m_target && !m_started)
            return "(scdbg) [idle] ";
        if (m_exited)
            return "(scdbg) [exited] ";
        return "(scdbg) [stopped] ";
    }

    std::vector<std::string> debugger::complete_line(const std::string &line) const {
        std::vector<std::string> syms;
        if (m_elf.valid()) {
            for (const auto &sym : m_elf.symbols()) {
                if (!sym.name.empty())
                    syms.push_back(sym.name);
            }
        }
        return m_commands.complete(line, syms);
    }

    bool debugger::source_file(const std::string &path) {
        if (m_source_depth >= 8) {
            std::cerr << "error: maximum source nesting depth exceeded\n";
            return false;
        }
        std::ifstream input(path);
        if (!input) {
            std::cerr << "error: cannot open script file '" << path << "'\n";
            return false;
        }
        ++m_source_depth;
        bool ok = true;
        std::string line;
        while (!m_quit && std::getline(input, line)) {
            const std::string trimmed = trim(line);
            if (trimmed.empty() || trimmed[0] == '#')
                continue;
            if (!execute_command(trimmed))
                ok = false;
        }
        --m_source_depth;
        return ok;
    }

    void debugger::load_init_file() {
        const char *home = std::getenv("HOME");
        if (!home || !*home)
            return;
        const std::string init_path = std::string(home) + "/.scdbginit";
        std::ifstream probe(init_path);
        if (probe.good()) {
            probe.close();
            source_file(init_path);
        }
    }

    bool debugger::set_logging(bool enable) {
        if (!enable) {
            m_log_sink.reset();
            m_config.logging_enabled = false;
            return true;
        }
        m_log_sink.reset();
        auto sink = std::unique_ptr<log_sink>(new log_sink());
        sink->file.open(m_config.logging_file, std::ios::out | std::ios::app);
        if (!sink->file) {
            std::cerr << "error: cannot open log file '" << m_config.logging_file << "'\n";
            m_config.logging_enabled = false;
            return false;
        }
        sink->original = std::cout.rdbuf();
        sink->tee.reset(new tee_streambuf(sink->original, sink->file.rdbuf()));
        std::cout.rdbuf(sink->tee.get());
        m_log_sink = std::move(sink);
        m_config.logging_enabled = true;
        return true;
    }

    bool debugger::configure_setting(const std::vector<std::string> &args) {
        if (args.size() < 2) {
            std::cerr << "usage: set <context|context-sections|color|prompt|logging> <value>\n";
            return false;
        }
        const std::string &opt = args[1];
        if (opt == "context") {
            bool on = false;
            if (args.size() != 3 || !parse_bool_toggle(args[2], on)) {
                std::cerr << "usage: set context on|off\n";
                return false;
            }
            m_config.auto_context = on;
            return true;
        }
        if (opt == "context-clear") {
            bool on = false;
            if (args.size() != 3 || !parse_bool_toggle(args[2], on)) {
                std::cerr << "usage: set context-clear on|off\n";
                return false;
            }
            m_config.context_clear = on;
            return true;
        }
        if (opt == "color") {
            bool on = false;
            if (args.size() != 3 || !parse_bool_toggle(args[2], on)) {
                std::cerr << "usage: set color on|off\n";
                return false;
            }
            m_config.color = on;
            m_config.color_explicit = true;
            return true;
        }
        if (opt == "prompt") {
            if (args.size() != 3 || (args[2] != "status" && args[2] != "default")) {
                std::cerr << "usage: set prompt status|default\n";
                return false;
            }
            m_config.status_prompt = (args[2] == "status");
            return true;
        }
        if (opt == "context-sections") {
            if (args.size() < 3) {
                std::cerr
                    << "usage: set context-sections <regs|disasm|source|stack|backtrace ...>\n";
                return false;
            }
            std::vector<std::string> sections;
            for (std::size_t i = 2; i < args.size(); ++i) {
                if (!is_valid_context_section(args[i])) {
                    std::cerr << "error: unknown context section '" << args[i] << "'\n";
                    return false;
                }
                sections.push_back(args[i]);
            }
            m_config.context_sections = std::move(sections);
            return true;
        }
        if (opt == "logging") {
            if (args.size() == 3) {
                bool on = false;
                if (parse_bool_toggle(args[2], on))
                    return set_logging(on);
            } else if (args.size() == 4 && args[2] == "file") {
                m_config.logging_file = args[3];
                if (m_config.logging_enabled)
                    return set_logging(true);
                return true;
            }
            std::cerr << "usage: set logging on|off | set logging file <path>\n";
            return false;
        }
        return false;
    }

    void debugger::on_stop() {
        if (is_exited() || m_auto_resume)
            return;
        if (m_config.auto_context)
            print_context(*this, m_config);
    }

    void debugger::run_interactive() {
        load_init_file();
        if (!m_config.color_explicit && isatty(STDOUT_FILENO))
            m_config.color = true;
        std::string history_path;
        const char *home = std::getenv("HOME");
        if (home && *home)
            history_path = std::string(home) + "/.scdbg_history";
        linenoiseHistorySetMaxLen(500);
        if (!history_path.empty())
            linenoiseHistoryLoad(history_path.c_str());

        g_completion_debugger = this;
        linenoiseSetCompletionCallback(completion_callback);

        std::string last_command;
        std::cout << "Type 'help' for commands, Ctrl-D to quit.\n";
        while (!m_quit) {
            errno = 0;
            const std::string prompt = prompt_string();
            char *line = linenoise(prompt.c_str());
            if (line == nullptr) {
                if (errno == EAGAIN) { // Ctrl-C: 取消当前行，而不是退出
                    continue;
                }
                break;
            }

            std::string text{line};
            linenoiseFree(line);
            const std::string trimmed = trim(text);
            if (trimmed.empty()) {
                if (!m_defining_commands && !last_command.empty()) {
                    execute_command(last_command);
                }
                continue;
            }

            linenoiseHistoryAdd(text.c_str());
            const bool was_defining = m_defining_commands != 0;
            execute_command(text);
            if (!was_defining && !m_defining_commands) {
                const auto tokens = split_ws(trimmed);
                const std::string resolved =
                    tokens.empty() ? "" : m_commands.resolve_name(tokens[0]);
                if (resolved == "run" || resolved == "file" || resolved == "delete" ||
                    resolved == "detach" || resolved == "quit" || resolved == "commands") {
                    last_command.clear();
                } else {
                    last_command = trimmed;
                }
            } else {
                last_command.clear();
            }
        }

        linenoiseSetCompletionCallback(nullptr);
        g_completion_debugger = nullptr;
        if (!history_path.empty())
            linenoiseHistorySave(history_path.c_str());
    }

    bool debugger::run_batch_stdin() {
        bool ok = true;
        std::string line;
        while (!m_quit && std::getline(std::cin, line)) {
            if (!execute_command(line)) {
                ok = false;
            }
        }
        return ok;
    }

    bool debugger::execute_command(const std::string &line) {
        const std::string trimmed = trim(line);
        if (trimmed.empty()) {
            return true;
        }
        try {
            if (m_defining_commands) {
                if (trimmed == "end") {
                    const int id = m_defining_commands;
                    m_defining_commands = 0;
                    m_breakpoints.set_commands(id, m_command_lines);
                    m_command_lines.clear();
                } else {
                    m_command_lines.push_back(trimmed);
                }
                return true;
            }
            return handle_command(trimmed);
        } catch (const std::exception &e) {
            std::cerr << "error: " << e.what() << "\n";
            return false;
        }
    }

    bool debugger::finish_command_input() {
        if (!m_defining_commands)
            return true;
        std::cerr << "error: unterminated breakpoint commands; expected 'end'\n";
        m_defining_commands = 0;
        m_command_lines.clear();
        return false;
    }

    bool debugger::handle_command(const std::string &line) {
        auto args = split_ws(line);
        if (args.empty()) {
            return true;
        }

        std::string format_spec;
        const command_spec *spec = m_commands.resolve(args[0], &format_spec);
        if (!spec || !spec->handler) {
            std::cerr << "Unknown command: " << args[0] << " (type 'help')\n";
            return false;
        }

        if (is_exited() && !spec->allow_exited) {
            std::cerr << "The program is not being run.\n";
            return false;
        }

        const command_context ctx{*this, line, std::move(args), spec->name, std::move(format_spec)};
        return spec->handler(ctx);
    }

    void debugger::continue_execution() {
        resume_execution(signal_delivery{});
    }

    void debugger::pass_signal(int signo) {
        signal_delivery delivery;
        delivery.signo = signo;
        delivery.pass = true;
        resume_execution(delivery);
    }

    void debugger::resume_execution(signal_delivery delivery) {
        if (is_exited())
            throw std::runtime_error("the program is not being run");
        do {
            m_auto_resume = false;
            // A requested signal at a signal-delivery stop must be delivered
            // before attempting the faulting instruction again. At a normal
            // breakpoint, keep the original step-then-deliver behavior.
            if (!(delivery.pass && m_last_stop.type == stop_event::kind::signal))
                step_over_breakpoint();
            else
                m_interrupted_step = false;
            // A signal or hardware watchpoint during the hidden instruction
            // step must be presented to the user rather than resumed over.
            if (is_exited())
                return;
            if (m_interrupted_step)
                return;
            invalidate_frames();
            if (!m_target->resume(resume_mode::cont, delivery))
                throw std::runtime_error("failed to continue target: " +
                                         std::string(std::strerror(errno)));
            delivery = signal_delivery{};
            wait_for_signal();
            if (!is_exited())
                refresh_modules();
        } while (!is_exited() && m_auto_resume);
    }

    bool debugger::set_breakpoint_at_address(std::uintptr_t addr, bool silent) {
        if (is_exited() && !has_file())
            throw std::runtime_error("no executable file specified");
        const auto before = m_breakpoints.all().size();
        int id;
        try {
            id = m_breakpoints.create({addr}, "", silent);
        } catch (const std::exception &e) {
            throw std::runtime_error("failed to set breakpoint at " + addr_string(addr) + ": " +
                                     e.what());
        }
        if (!silent) {
            if (before == m_breakpoints.all().size())
                std::cout << "Breakpoint already set at address ";
            else
                std::cout << "Set breakpoint at address ";
            std::cout << addr_string(addr) << " (breakpoint " << id << ")\n";
        }
        return true;
    }

    bool debugger::set_breakpoint_at_rva(std::uint64_t offset) {
        if (!is_exited()) {
            return set_breakpoint_at_address(m_load_address + offset);
        }
        if (!has_file()) {
            std::cerr << "error: no executable file specified\n";
            return false;
        }
        const std::string name = "brva:" + addr_string(offset);
        const auto before = m_breakpoints.all().size();
        const int id = m_breakpoints.create({}, name);
        if (before == m_breakpoints.all().size()) {
            std::cout << "Breakpoint already set (breakpoint " << id << ")\n";
        } else {
            std::cout << "Breakpoint " << id << " <pending> " << name << "\n";
        }
        return true;
    }

    std::vector<std::uintptr_t> debugger::function_addresses(const std::string &name) {
        std::vector<std::uintptr_t> addresses;
        const bool pretty_name =
            name.find('(') != std::string::npos || name.find("::") != std::string::npos;

        for (const auto &mod : m_modules.modules()) {
            // ELF names are cheap to scan and tell us which modules are worth
            // paying a libdw parse for. Main is always a candidate so static
            // functions known only to DWARF remain breakable.
            std::vector<std::uintptr_t> elf_addresses;
            bool elf_match = false;
            if (mod->elf.valid()) {
                for (const auto &sym : mod->elf.symbols()) {
                    const bool matches =
                        sym.name == name || (pretty_name && demangle(sym.name) == name);
                    if (matches && sym.value &&
                        (sym.type == symbol_type::func || sym.type == symbol_type::notype)) {
                        elf_addresses.push_back(mod->relocate(sym.value));
                        elf_match = true;
                    }
                }
            }

            const bool wants_debug = mod->is_main || elf_match || mod->has_debug_section() ||
                                     (mod->debug && mod->debug->loaded());

            bool dwarf_found = false;
            if (wants_debug && mod->debug) {
                for (const auto &function : mod->debug->functions(name)) {
                    if (!function.valid())
                        continue;
                    auto address = function.low_pc;
                    // Stop after the entry row so the frame prologue has run.
                    try {
                        const auto first = mod->debug->find_line(address);
                        std::uint64_t next = function.high_pc;
                        for (const auto &row : mod->debug->lines()) {
                            if (!row.end_sequence && row.is_stmt && row.address > first.address &&
                                row.address >= function.low_pc && row.address < next)
                                next = row.address;
                        }
                        if (next < function.high_pc)
                            address = next;
                    } catch (const std::exception &) {
                    }
                    addresses.push_back(mod->relocate(address));
                    dwarf_found = true;
                }
            }

            if (!dwarf_found)
                addresses.insert(addresses.end(), elf_addresses.begin(), elf_addresses.end());
        }

        std::sort(addresses.begin(), addresses.end());
        addresses.erase(std::unique(addresses.begin(), addresses.end()), addresses.end());
        return addresses;
    }

    bool debugger::set_breakpoint_at_function(const std::string &name) {
        if (is_exited()) {
            if (!has_file()) {
                std::cerr << "error: no executable file specified\n";
                return false;
            }
            const auto before = m_breakpoints.all().size();
            const int id = m_breakpoints.create({}, name);
            if (before == m_breakpoints.all().size()) {
                std::cout << "Breakpoint already set (breakpoint " << id << ")\n";
            } else {
                std::cout << "Breakpoint " << id << " <pending> " << name << "\n";
            }
            return true;
        }
        refresh_modules();
        const auto addresses = function_addresses(name);
        const auto before = m_breakpoints.all().size();
        const int id = m_breakpoints.create(addresses, name);
        ensure_loader_breakpoint();
        if (before == m_breakpoints.all().size()) {
            std::cout << "Breakpoint already set (breakpoint " << id << ")\n";
        } else if (addresses.empty()) {
            std::cout << "Breakpoint " << id << " <pending> " << name << "\n";
        } else {
            for (auto addr : addresses)
                std::cout << "Set breakpoint at address " << addr_string(addr) << " (breakpoint "
                          << id << ")\n";
        }
        return true;
    }

    void debugger::ensure_loader_breakpoint() {
        if (m_loader_breakpoint)
            return;
        const auto addresses = function_addresses("_dl_debug_state");
        if (!addresses.empty())
            m_loader_breakpoint = m_breakpoints.create(addresses, "", true);
        else {
            bool pending = false;
            for (const auto &entry : m_breakpoints.all())
                if (!entry.second.internal && entry.second.locations.empty())
                    pending = true;
            if (pending)
                std::cerr << "warning: loader rendezvous unavailable; pending symbols resolve at "
                             "subsequent stops\n";
        }
    }

    void debugger::resolve_pending_breakpoints() {
        for (const auto &entry : m_breakpoints.all()) {
            const auto &bp = entry.second;
            if (bp.internal || bp.name.empty())
                continue;
            std::vector<std::uintptr_t> addresses;
            if (bp.name.rfind("brva:", 0) == 0) {
                std::uint64_t offset = 0;
                if (parse_u64(bp.name.substr(5), offset))
                    addresses.push_back(m_load_address + offset);
            } else if (bp.name.find(':') != std::string::npos) {
                const auto colon = bp.name.rfind(':');
                const std::string file = bp.name.substr(0, colon);
                int line = 0;
                if (colon > 0 && parse_int(bp.name.substr(colon + 1), line) && line > 0) {
                    for (const auto &mod : m_modules.modules()) {
                        if (!mod->debug || !mod->debug->available())
                            continue;
                        const auto found =
                            mod->debug->source_addresses(file, static_cast<unsigned>(line));
                        if (!found.empty())
                            addresses.push_back(mod->relocate(found.front()));
                    }
                }
            } else {
                addresses = function_addresses(bp.name);
            }
            if (addresses == bp.locations)
                continue;
            const bool pending = bp.locations.empty();
            const int id = bp.id;
            m_breakpoints.bind(id, std::move(addresses));
            if (pending && !bp.locations.empty())
                std::cout << "Resolved breakpoint " << id << " (" << bp.name << ")\n";
        }
    }

    bool debugger::set_breakpoint_at_source_line(const std::string &file, unsigned line) {
        if (is_exited()) {
            if (!has_file()) {
                std::cerr << "error: no executable file specified\n";
                return false;
            }
            if (m_debug && m_debug->available() && m_debug->source_addresses(file, line).empty()) {
                std::cerr << "error: no statement at " << file << ":" << line
                          << " (source debug information required)\n";
                return false;
            }
            const std::string name = file + ":" + std::to_string(line);
            const auto before = m_breakpoints.all().size();
            const int id = m_breakpoints.create({}, name);
            if (before == m_breakpoints.all().size()) {
                std::cout << "Breakpoint already set (breakpoint " << id << ")\n";
            } else {
                std::cout << "Breakpoint " << id << " <pending> " << name << "\n";
            }
            return true;
        }
        refresh_modules();

        auto try_module = [&](const module &mod) -> bool {
            if (!mod.debug || !mod.debug->available())
                return false;
            const auto addresses = mod.debug->source_addresses(file, line);
            // Keep one location per module when a line has multiple statement rows.
            return !addresses.empty() && set_breakpoint_at_address(mod.relocate(addresses.front()));
        };

        bool found = false;
        std::vector<const module *> fallback;
        for (const auto &mod : m_modules.modules()) {
            if (!mod->debug)
                continue;
            const bool likely = mod->is_main || mod->has_debug_section() || mod->debug->loaded();
            if (likely) {
                if (try_module(*mod))
                    found = true;
            } else {
                fallback.push_back(mod.get());
            }
        }

        // Shared libraries with separate (debuglink/build-id) debug info are
        // only parsed if the source line was not found in a likely module.
        if (!found) {
            for (const auto *mod : fallback) {
                if (try_module(*mod))
                    found = true;
            }
        }

        if (!found) {
            std::cerr << "error: no statement at " << file << ":" << line
                      << " (source debug information required)\n";
            return false;
        }
        return true;
    }

    void debugger::dump_registers() {
        for (const auto &rd : g_register_descriptors) {
            std::cout << std::left << std::setw(9) << rd.name << "0x" << std::right << std::setw(16)
                      << std::setfill('0') << std::hex << get_register_value(*m_target, rd.r)
                      << "\n";
        }
        std::cout << std::dec << std::setfill(' ');
    }

    bool debugger::try_read_memory(std::uint64_t address, std::uint64_t &value) {
        if (!m_target->read_word(address, value)) {
            return false;
        }
        m_breakpoints.overlay(address, &value, sizeof(value));
        return true;
    }

    bool debugger::read_bytes(std::uint64_t address, void *buffer, std::size_t length) {
        if (!m_target->read_memory(address, buffer, length)) {
            return false;
        }
        m_breakpoints.overlay(address, buffer, length);
        return true;
    }

    std::uint64_t debugger::read_memory(std::uint64_t address) {
        std::uint64_t value = 0;
        if (!try_read_memory(address, value)) {
            throw std::runtime_error("cannot read memory at " + addr_string(address));
        }
        return value;
    }

    void debugger::write_memory(std::uint64_t address, std::uint64_t value) {
        invalidate_frames();
        m_breakpoints.write_word(address, value);
    }

    std::uint64_t debugger::get_pc() {
        return get_register_value(*m_target, reg::rip);
    }

    void debugger::set_pc(std::uint64_t pc) {
        invalidate_frames();
        if (!set_register_value(*m_target, reg::rip, pc))
            throw std::runtime_error("failed to set rip");
    }

    bool debugger::step_over_breakpoint() {
        m_interrupted_step = false;
        if (is_exited())
            return false;
        const auto pc = get_pc();
        if (!m_breakpoints.inserted(pc))
            return false;
        m_breakpoints.suspend(pc);
        m_stepping_breakpoint = true;
        try {
            invalidate_frames();
            if (!m_target->resume(resume_mode::step_insn, signal_delivery{}))
                throw std::runtime_error("failed to single-step over breakpoint");
            wait_for_signal();
            m_stepping_breakpoint = false;
            if (!is_exited())
                m_breakpoints.restore(pc);
            m_interrupted_step =
                m_last_stop.type != stop_event::kind::step &&
                !(m_last_stop.type == stop_event::kind::watchpoint && m_auto_resume);
        } catch (...) {
            m_stepping_breakpoint = false;
            if (!is_exited())
                m_breakpoints.restore(pc);
            throw;
        }
        return true;
    }

    void debugger::wait_for_signal() {
        invalidate_frames();
        if (is_exited()) {
            return;
        }

        stop_event event;
        if (!m_target->wait(event)) {
            std::cerr << "error: failed to wait for the target\n";
            m_exited = true;
            return;
        }

        m_last_stop = event;
        m_auto_resume = false;
        m_user_breakpoint_stop = false;
        m_stop_breakpoints.clear();

        if (event.type == stop_event::kind::exited) {
            m_exited = true;
            m_exit_code = event.exit_code;
            std::cout << "Process " << m_pid << " exited with code " << m_exit_code << "\n";
            return;
        }

        if (event.type == stop_event::kind::signalled) {
            m_exited = true;
            m_term_signal = event.term_signal;
            std::cout << "Process " << m_pid << " terminated by signal " << m_term_signal << " ("
                      << strsignal(m_term_signal) << ")\n";
            return;
        }

        if (event.type == stop_event::kind::step) {
            return;
        }

        if (event.type == stop_event::kind::watchpoint) {
            process_breakpoint_hits(m_breakpoints.hits(get_pc(), event.watch_mask), get_pc(), true);
            return;
        }

        if (event.type == stop_event::kind::trap) {
            handle_sigtrap(event);
            return;
        }

        if (event.initial) {
            // PTRACE_ATTACH 的初始 SIGSTOP 不需要当作异常报告。
            return;
        }

        const int signo = event.signal;
        switch (signo) {
        case SIGSEGV:
        case SIGBUS:
        case SIGILL:
        case SIGFPE:
            std::cout << "Program stopped by " << strsignal(signo) << " at 0x" << std::hex
                      << event.fault_addr << std::dec << "\n";
            break;
        case SIGSTOP:
            std::cout << "Program stopped (SIGSTOP).\n";
            break;
        default:
            std::cout << "Program stopped by signal " << signo << " (" << strsignal(signo) << ")\n";
            break;
        }
    }

    bool debugger::dwarf_ok() const {
        // Keep this cheap: checking every module would force lazy libdw
        // backends (notably libc's) to parse at startup.
        return m_debug && m_debug->available();
    }

    bool debugger::dwarf_ok_at(std::uint64_t runtime_pc) const {
        const auto *mod = m_modules.find(runtime_pc);
        return mod && mod->debug && mod->debug->available();
    }

    function_info debugger::get_function_from_pc(std::uint64_t runtime_pc) {
        auto *mod = m_modules.find(runtime_pc);
        if (!mod || !mod->debug || !mod->debug->available())
            throw std::runtime_error("DWARF debug information is unavailable for this module");
        auto function = mod->debug->find_function(mod->unrelocate(runtime_pc));
        if (!function.valid())
            throw std::out_of_range("Cannot find function");
        function.name = demangle(function.name);
        function.low_pc = mod->relocate(function.low_pc);
        function.high_pc = mod->relocate(function.high_pc);
        return function;
    }

    source_line debugger::get_line_entry_from_pc(std::uint64_t runtime_pc) {
        auto *mod = m_modules.find(runtime_pc);
        if (!mod || !mod->debug || !mod->debug->available())
            throw std::runtime_error("DWARF debug information is unavailable for this module");
        auto line = mod->debug->find_line(mod->unrelocate(runtime_pc));
        line.address = mod->relocate(line.address);
        return line;
    }

    std::vector<debug_variable> debugger::variables_at(std::uint64_t runtime_pc,
                                                       std::uint64_t frame_base) {
        auto *mod = m_modules.find(runtime_pc);
        if (!mod || !mod->debug || !mod->debug->available())
            throw std::runtime_error("DWARF debug information is unavailable for this module");
        const auto &snapshot = stack_frames();
        const stack_frame *frame = nullptr;
        for (const auto &candidate : snapshot.frames) {
            if (candidate.lookup_pc == runtime_pc &&
                ((candidate.cfa_known && candidate.cfa == frame_base) ||
                 (!candidate.cfa_known && frame_base == 0 &&
                  &candidate == &snapshot.frames.front()))) {
                frame = &candidate;
                break;
            }
        }
        const auto link_pc = mod->unrelocate(runtime_pc);
        const auto base_info = mod->debug->frame_base(link_pc);
        const auto cfa = frame_base;
        bool base_available =
            frame && frame->cfa_known && base_info.type == frame_base_info::kind::cfa;
        if (frame && base_info.type == frame_base_info::kind::reg &&
            base_info.regnum < frame->known.size() && frame->known[base_info.regnum]) {
            frame_base = frame->registers[base_info.regnum];
            base_available = true;
        }
        auto variables = mod->debug->variables(link_pc, frame_base);
        for (auto &variable : variables) {
            if (variable.has_cfa_offset) {
                if (!base_available)
                    variable.kind = debug_variable::location::unavailable;
                else if (frame->cfa_known)
                    variable.cfa_offset += static_cast<std::int64_t>(frame_base - cfa);
                if (!frame || !frame->cfa_known)
                    variable.has_cfa_offset = false;
            }
            if (variable.reg_relative) {
                if (frame && variable.regnum < frame->known.size() &&
                    frame->known[variable.regnum]) {
                    const auto computed = frame->registers[variable.regnum] +
                                          static_cast<std::uint64_t>(variable.reg_offset);
                    if (variable.kind == debug_variable::location::memory) {
                        variable.address = computed;
                        if (frame->cfa_known) {
                            variable.cfa_offset = static_cast<std::int64_t>(computed - frame->cfa);
                            variable.has_cfa_offset = true;
                        }
                    } else if (variable.kind == debug_variable::location::immediate) {
                        variable.value = computed;
                    }
                } else {
                    variable.kind = debug_variable::location::unavailable;
                }
                variable.reg_relative = false;
            }
            if (variable.kind == debug_variable::location::reg) {
                if (frame && variable.regnum < frame->known.size() && frame->known[variable.regnum])
                    variable.value = frame->registers[variable.regnum];
                else
                    variable.kind = debug_variable::location::unavailable;
            }
            if (variable.relocate) {
                variable.address = mod->relocate(variable.address);
                variable.relocate = false;
            }
        }
        return variables;
    }

    void debugger::initialise_load_address() {
        m_load_address = 0;

        if (is_exited() || !m_elf.is_pie()) {
            return;
        }

        const auto entries = read_process_maps(m_pid);
        if (entries.empty()) {
            std::cerr << "warning: cannot read /proc/" << m_pid
                      << "/maps; PIE base unavailable (break by symbol may fail).\n";
            return;
        }

        std::string target = m_prog_name;
        char resolved[PATH_MAX];
        if (realpath(m_prog_name.c_str(), resolved) != nullptr) {
            target = resolved;
        }

        for (const auto &entry : entries) {
            if (entry.path == target) {
                m_load_address = entry.start - entry.offset;
                return;
            }
        }

        std::cerr << "warning: could not locate '" << target
                  << "' in /proc/<pid>/maps; PIE base unavailable.\n";
    }

    std::uint64_t debugger::offset_load_address(std::uint64_t addr) const {
        return addr - m_load_address;
    }

    std::uint64_t debugger::offset_dwarf_address(std::uint64_t addr) const {
        return addr + m_load_address;
    }

    void debugger::print_source(const std::string &file_name, unsigned line,
                                unsigned n_lines_context) {
        std::ifstream file{file_name};
        if (!file) {
            std::cout << "  (source file not found: " << file_name << ")\n";
            return;
        }

        const unsigned start_line = line > n_lines_context ? line - n_lines_context : 1;
        const unsigned end_line = line + n_lines_context;

        std::string text;
        unsigned current_line = 1;
        while (current_line < start_line && std::getline(file, text)) {
            ++current_line;
        }

        if (current_line < start_line) {
            std::cout << "  (line " << line << " is past the end of " << file_name << ")\n";
            return;
        }

        bool printed = false;
        while (current_line <= end_line && std::getline(file, text)) {
            std::cout << (current_line == line ? "> " : "  ") << text << "\n";
            ++current_line;
            printed = true;
        }

        if (!printed) {
            std::cout << "  (no source line " << line << " in " << file_name << ")\n";
        }
    }

    void debugger::process_breakpoint_hits(const std::vector<int> &ids, std::uintptr_t pc,
                                           bool watch) {
        m_stop_breakpoints = ids;
        bool stop = false, show_source = false;
        for (int id : ids) {
            auto &bp = m_breakpoints.get(id);
            if (id == m_loader_breakpoint)
                continue;
            if (bp.internal) {
                stop = true;
                show_source = true;
                continue;
            }
            if (!m_breakpoints.accepts(id))
                continue;
            if (!bp.condition.empty()) {
                expr_value condition;
                std::string error;
                if (!evaluate_expression(*this, bp.condition, condition, error)) {
                    std::cerr << "warning: breakpoint " << id << " condition: " << error << "\n";
                    stop = true;
                    show_source = true;
                    m_user_breakpoint_stop = true;
                    continue;
                }
                if (!condition.available || condition.scalar == 0)
                    continue;
            }
            bool silent =
                std::find(bp.commands.begin(), bp.commands.end(), "silent") != bp.commands.end();
            bool continued = false;
            if (!silent) {
                if (watch)
                    std::cout << "Hit watchpoint " << id << " at address " << addr_string(pc)
                              << "\n";
                else
                    std::cout << "Hit breakpoint at address " << addr_string(pc) << " (breakpoint "
                              << id << ")\n";
                show_source = true;
            }
            for (const auto &line : bp.commands) {
                if (line == "continue" || line == "c")
                    continued = true;
                else if (line.compare(0, 8, "printf \"") == 0) {
                    const auto text = line.substr(8, line.size() - 9);
                    for (std::size_t i = 0; i < text.size(); ++i) {
                        if (text[i] == '\\' && i + 1 < text.size()) {
                            const char escaped = text[++i];
                            std::cout << (escaped == 'n' ? '\n' : escaped == 't' ? '\t' : escaped);
                        } else
                            std::cout << text[i];
                    }
                }
            }
            if (!continued) {
                stop = true;
                m_user_breakpoint_stop = true;
            }
        }
        m_auto_resume = !stop;
        if (show_source) {
            try {
                auto line = get_line_entry_from_pc(pc);
                if (!line.file.empty())
                    print_source(line.file, line.line);
            } catch (const std::exception &) {
            }
        }
    }

    void debugger::handle_sigtrap(const stop_event &event) {
        // The initial exec/attach stop is not a user-visible trap.
        if (!m_started)
            return;
        if (event.signal_code != SI_KERNEL && event.signal_code != TRAP_BRKPT) {
            // raise(SIGTRAP) / tgkill(SIGTRAP) is a real user-visible stop, not
            // one of our INT3 sites; never swallow it silently.
            std::cout << "SIGTRAP at address " << addr_string(get_pc()) << "\n";
            return;
        }
        const auto pc = get_pc();
        // Only our INT3 advances RIP by a byte that we must undo. An inferior
        // int3 / raise(SIGTRAP) must never rewind an unrelated instruction.
        if (!pc || !m_breakpoints.inserted(pc - 1)) {
            std::cout << "SIGTRAP at address " << addr_string(pc) << "\n";
            return;
        }
        set_pc(pc - 1);
        const auto ids = m_breakpoints.hits(pc - 1);
        if (!m_stepping_breakpoint)
            refresh_modules();
        process_breakpoint_hits(ids, pc - 1, false);
    }

    void debugger::single_step_instruction() {
        if (is_exited()) {
            return;
        }
        invalidate_frames();
        if (!m_target->resume(resume_mode::step_insn, signal_delivery{})) {
            std::cerr << "error: PTRACE_SINGLESTEP failed: " << std::strerror(errno) << "\n";
            return;
        }
        wait_for_signal();
    }

    void debugger::single_step_instruction_with_breakpoint_check() {
        if (m_breakpoints.inserted(get_pc())) {
            step_over_breakpoint();
        } else {
            single_step_instruction();
        }
    }

    void debugger::step_out() {
        if (is_exited()) {
            std::cerr << "The program is not being run.\n";
            return;
        }

        const auto &snapshot = stack_frames();
        const auto return_address =
            snapshot.frames.empty() ? 0 : snapshot.frames.front().return_address;
        if (return_address == 0) {
            std::cerr << "error: cannot determine the return address";
            if (!snapshot.error.empty())
                std::cerr << ": " << snapshot.error;
            std::cerr << "\n";
            return;
        }

        const auto expected_sp = snapshot.frames.front().cfa;
        const bool expected_sp_known = snapshot.frames.front().cfa_known;
        const int temporary = m_breakpoints.create({return_address}, "", true);
        try {
            do {
                continue_execution();
                // Recursive calls can return through the same instruction. The
                // selected physical frame is gone only when its CFA is reached.
                if (is_exited() || m_interrupted_step || m_user_breakpoint_stop ||
                    m_last_stop.type != stop_event::kind::trap ||
                    std::find(m_stop_breakpoints.begin(), m_stop_breakpoints.end(), temporary) ==
                        m_stop_breakpoints.end() ||
                    get_pc() != return_address || !expected_sp_known ||
                    get_register_value(*m_target, reg::rsp) >= expected_sp)
                    break;
            } while (true);
        } catch (...) {
            m_breakpoints.erase(temporary);
            throw;
        }
        m_breakpoints.erase(temporary);
    }

    void debugger::step_over_instruction() {
        if (is_exited()) {
            std::cerr << "The program is not being run.\n";
            return;
        }

        const auto pc = get_pc();
        std::uint8_t buf[16]{};
        bool is_call = false;
        std::size_t insn_size = 0;

        if (read_bytes(pc, buf, sizeof(buf))) {
            const auto insns = disassemble(pc, buf, sizeof(buf), 1);
            if (!insns.empty() && insns.front().size > 0) {
                const auto &text = insns.front().text;
                if (text.rfind("call", 0) == 0 &&
                    (text.size() == 4 || text[4] == ' ' || text[4] == '\t' || text[4] == 'q')) {
                    is_call = true;
                    insn_size = insns.front().size;
                }
            } else if (buf[0] == 0xe8) {
                // Fallback when Capstone is disabled: near relative call (rel32).
                is_call = true;
                insn_size = 5;
            }
        }

        if (!is_call || insn_size == 0) {
            single_step_instruction_with_breakpoint_check();
            return;
        }

        const std::uintptr_t next_pc = pc + insn_size;
        const auto initial_rsp = get_register_value(*m_target, reg::rsp);
        const int temporary = m_breakpoints.create({next_pc}, "", true);
        try {
            do {
                continue_execution();
                if (is_exited() || m_interrupted_step || m_user_breakpoint_stop ||
                    m_last_stop.type != stop_event::kind::trap ||
                    std::find(m_stop_breakpoints.begin(), m_stop_breakpoints.end(), temporary) ==
                        m_stop_breakpoints.end() ||
                    get_pc() != next_pc || get_register_value(*m_target, reg::rsp) >= initial_rsp)
                    break;
            } while (true);
        } catch (...) {
            m_breakpoints.erase(temporary);
            throw;
        }
        m_breakpoints.erase(temporary);
    }

    void debugger::step_in() {
        if (is_exited()) {
            std::cerr << "The program is not being run.\n";
            return;
        }

        source_line start;
        try {
            start = get_line_entry_from_pc(get_pc());
        } catch (const std::exception &) {
            // No source line info at current PC: fall back to instruction-level step.
            single_step_instruction_with_breakpoint_check();
            if (!is_exited()) {
                std::cout << "stopped at 0x" << std::hex << get_pc() << std::dec << "\n";
            }
            return;
        }

        constexpr int kStepLimit = 1000000;
        for (int steps = 0; steps < kStepLimit && !is_exited(); ++steps) {
            single_step_instruction_with_breakpoint_check();
            if (is_exited() || m_last_stop.type == stop_event::kind::signal ||
                (m_last_stop.type == stop_event::kind::watchpoint && !m_auto_resume) ||
                (m_last_stop.type == stop_event::kind::trap && !m_auto_resume))
                return;
            try {
                const auto entry = get_line_entry_from_pc(get_pc());
                if (entry.line != start.line || entry.file != start.file) {
                    if (!entry.file.empty())
                        print_source(entry.file, entry.line);
                    else
                        std::cout << "stopped at 0x" << std::hex << get_pc() << std::dec << "\n";
                    return;
                }
            } catch (const std::out_of_range &) {
                // A call may pass through a PLT or prologue without a line row.
            } catch (const std::runtime_error &) {
                // Continue instruction stepping until source is available again.
            }
        }

        if (!is_exited()) {
            std::cout << "step limit reached at 0x" << std::hex << get_pc() << std::dec << "\n";
        }
    }

    void debugger::step_over() {
        if (is_exited()) {
            std::cerr << "The program is not being run.\n";
            return;
        }

        int temporary = 0;
        std::uint64_t initial_cfa = 0;
        bool initial_cfa_known = false;
        try {
            const auto pc = get_pc();
            const auto func = get_function_from_pc(pc);
            const auto start_line = get_line_entry_from_pc(pc).address;
            auto *mod = m_modules.find(pc);
            if (!mod || !mod->debug)
                throw std::runtime_error("cannot find the line table for this function");

            // One internal breakpoint with all candidate lines: sync() then
            // enables the whole set in one pass instead of O(lines^2).
            std::vector<std::uintptr_t> addresses;
            addresses.reserve(64);
            for (const auto &row : mod->debug->lines()) {
                if (row.end_sequence || !row.is_stmt)
                    continue;
                const auto address = mod->relocate(row.address);
                if (address < func.low_pc || address >= func.high_pc || address == start_line)
                    continue;
                addresses.push_back(address);
                if (addresses.size() >= 4096)
                    break;
            }

            const auto &snapshot = stack_frames();
            if (!snapshot.frames.empty()) {
                initial_cfa = snapshot.frames.front().cfa;
                initial_cfa_known = snapshot.frames.front().cfa_known;
                if (snapshot.frames.front().return_address != 0)
                    addresses.push_back(snapshot.frames.front().return_address);
            }
            if (addresses.empty())
                throw std::runtime_error("no source step location or known return address");

            temporary = m_breakpoints.create(std::move(addresses), "", true);
        } catch (const std::exception &) {
            // No source line info at current PC: fall back to instruction-level step-over.
            step_over_instruction();
            if (!is_exited()) {
                std::cout << "stopped at 0x" << std::hex << get_pc() << std::dec << "\n";
            }
            return;
        }

        try {
            do {
                continue_execution();
                if (is_exited() || m_interrupted_step || m_user_breakpoint_stop ||
                    m_last_stop.type != stop_event::kind::trap || !initial_cfa_known ||
                    std::find(m_stop_breakpoints.begin(), m_stop_breakpoints.end(), temporary) ==
                        m_stop_breakpoints.end())
                    break;
                const auto &current = stack_frames();
                if (current.frames.empty() || !current.frames.front().cfa_known ||
                    current.frames.front().cfa >= initial_cfa)
                    break;
            } while (true);
        } catch (...) {
            m_breakpoints.erase(temporary);
            throw;
        }
        m_breakpoints.erase(temporary);
    }

    void debugger::remove_breakpoint(std::uintptr_t addr) {
        std::vector<int> ids;
        for (const auto &entry : m_breakpoints.all()) {
            const auto &bp = entry.second;
            if (bp.internal &&
                std::find(bp.locations.begin(), bp.locations.end(), addr) != bp.locations.end())
                ids.push_back(bp.id);
        }
        for (int id : ids)
            m_breakpoints.erase(id);
    }

    void debugger::invalidate_frames() {
        m_frames_valid = false;
        m_frame_cache = {};
    }

    const unwind_result &debugger::stack_frames() {
        if (!m_frames_valid) {
            if (is_exited())
                m_frame_cache = {{}, "the program is not being run", false};
            else
                m_frame_cache = unwinder{}.unwind(*m_target);
            m_frames_valid = true;
        }
        return m_frame_cache;
    }

    std::vector<inline_function> debugger::inline_frames_at(std::uint64_t runtime_pc) {
        auto *mod = m_modules.find(runtime_pc);
        if (!mod || !mod->debug ||
            (!mod->is_main && !mod->has_debug_section() && !mod->debug->loaded()))
            return {};
        auto chain = mod->debug->inline_chain(mod->unrelocate(runtime_pc));
        for (auto &frame : chain)
            frame.name = demangle(frame.name);
        return chain;
    }

    void debugger::print_backtrace() {
        if (is_exited()) {
            std::cerr << "The program is not being run.\n";
            return;
        }
        const auto &snapshot = stack_frames();
        for (std::size_t index = 0; index < snapshot.frames.size(); ++index) {
            const auto &frame = snapshot.frames[index];
            for (const auto &inlined : inline_frames_at(frame.lookup_pc)) {
                std::cout << "  [inline] " << demangle(inlined.name);
                if (!inlined.call_file.empty())
                    std::cout << " at " << inlined.call_file << ":" << inlined.call_line;
                std::cout << "\n";
            }
            const auto name = symbolize(frame.lookup_pc);
            std::cout << "frame #" << std::dec << index << ": 0x" << std::hex << frame.pc;
            if (!name.empty())
                std::cout << " in " << name;
            if (frame.fallback)
                std::cout << " [frame-pointer fallback]";
            std::cout << std::dec << "\n";
        }
        if (!snapshot.error.empty())
            std::cout << "  (unwind stopped: " << snapshot.error << ")\n";
        if (snapshot.truncated)
            std::cout << "  (backtrace truncated)\n";
    }

    bool debugger::module_base_for(std::uint64_t runtime_addr, std::uintptr_t &base) const {
        const auto *mod = m_modules.find(runtime_addr);
        if (!mod)
            return false;
        base = mod->base;
        return true;
    }

    void debugger::print_pie() {
        if (!m_elf.valid()) {
            std::cerr << "error: no ELF image loaded\n";
            return;
        }
        const bool is_pie = m_elf.is_pie();
        std::cout << "PIE: " << (is_pie ? "enabled" : "disabled") << " ("
                  << (is_pie ? "ET_DYN" : "ET_EXEC") << ")\n";
        std::cout << "base: 0x" << std::hex << m_load_address << std::dec << "\n";
    }

    void debugger::print_libc() {
        bool found = false;
        for (const auto &mod : m_modules.modules()) {
            const auto name = mod->basename();
            if (name.find("libc.so") == std::string::npos)
                continue;
            found = true;
            std::cout << "libc: " << mod->path << "\n"
                      << "  base: 0x" << std::hex << mod->base;
            for (const char *needle : {"__libc_start_main", "system", "malloc", "free"}) {
                const auto syms = lookup_symbol(needle);
                if (!syms.empty())
                    std::cout << "\n  " << syms.front().name << " (0x" << std::hex
                              << syms.front().addr << ")";
            }
            std::cout << std::dec << "\n";
        }
        if (!found)
            std::cout << "libc is not mapped yet\n";
    }

    void debugger::print_canary() {
        // fs:0x28 holds the TLS canary on x86-64 glibc. Reading TLS through
        // the target is enough for the usual single-threaded pwn target.
        std::uint64_t fs_base = 0;
        if (!m_target->read_register(reg::fs_base, fs_base) || fs_base == 0) {
            std::cout << "canary: unavailable (cannot read fs_base)\n";
            return;
        }
        std::uint64_t canary = 0;
        if (!try_read_memory(fs_base + 0x28, canary)) {
            std::cout << "canary: unavailable (TLS not readable)\n";
            return;
        }
        std::cout << "canary: 0x" << std::hex << canary;
        if ((canary & 0xff) == 0)
            std::cout << " (looks valid: low byte is 0x00)";
        std::cout << std::dec << "\n";
    }

    std::uint64_t debugger::get_offset_pc() {
        return offset_load_address(get_pc());
    }

    std::vector<symbol> debugger::lookup_symbol(const std::string &name) {
        refresh_modules();

        std::vector<symbol> symbols;
        const bool pretty_name =
            name.find('(') != std::string::npos || name.find("::") != std::string::npos;
        for (const auto &mod : m_modules.modules()) {
            if (!mod->elf.valid()) {
                continue;
            }
            for (const auto &entry : mod->elf.symbols()) {
                if (entry.name != name && (!pretty_name || demangle(entry.name) != name)) {
                    continue;
                }
                if (entry.value == 0) {
                    continue;
                }
                symbols.push_back(symbol{entry.type, demangle(entry.name),
                                         mod->relocate(entry.value), entry.size, mod->basename()});
            }
        }
        return symbols;
    }

    std::string debugger::symbolize(std::uint64_t runtime_addr) {
        module *mod = m_modules.find(runtime_addr);
        if (mod == nullptr) {
            return "";
        }

        const std::uint64_t link_addr = mod->unrelocate(runtime_addr);

        // Calling bt/stack should not pay a full libdw parse for every shared
        // library. If the module has only separate debug info and is not loaded
        // yet, use its ELF symbol table; source/line commands still load DWARF
        // on demand when they actually need it.
        const bool prefer_debug =
            mod->is_main || mod->has_debug_section() || (mod->debug && mod->debug->loaded());
        if (!prefer_debug) {
            symbol sym;
            std::uint64_t offset = 0;
            if (find_elf_symbol(mod->elf, link_addr, sym, offset)) {
                std::string name = demangle(sym.name);
                if (offset != 0)
                    name += "+" + std::to_string(offset);
                return name;
            }
            return "";
        }

        if (mod->debug && mod->debug->available()) {
            try {
                const auto function = mod->debug->find_function(link_addr);
                if (function.valid() && !function.name.empty()) {
                    auto name = demangle(function.name);
                    if (link_addr > function.low_pc)
                        name += "+" + std::to_string(link_addr - function.low_pc);
                    return name;
                }
            } catch (const std::exception &) {
            }
        }

        symbol sym;
        std::uint64_t offset = 0;
        if (find_elf_symbol(mod->elf, link_addr, sym, offset)) {
            std::string name = demangle(sym.name);
            if (offset != 0) {
                name += "+" + std::to_string(offset);
            }
            return name;
        }

        return "";
    }

    std::shared_ptr<type_info> debugger::lookup_type(const std::string &name) {
        const std::uint64_t pc = get_pc();
        auto *mod = m_modules.find(pc);
        if (mod && mod->debug && mod->debug->available()) {
            if (auto type = mod->debug->type_by_name(name))
                return type;
        }

        auto builtin = std::make_shared<type_info>();
        builtin->type = type_info::kind::base;
        builtin->name = name;
        builtin->is_signed = true;
        if (name == "void")
            builtin->size = 0;
        else if (name == "char" || name == "signed char" || name == "unsigned char" ||
                 name == "bool" || name == "_Bool")
            builtin->size = 1;
        else if (name == "short" || name == "short int" || name == "unsigned short" ||
                 name == "short unsigned int")
            builtin->size = 2;
        else if (name == "int" || name == "signed" || name == "signed int" || name == "unsigned" ||
                 name == "unsigned int" || name == "float")
            builtin->size = 4;
        else if (name == "long" || name == "long int" || name == "unsigned long" ||
                 name == "long unsigned int" || name == "long long" ||
                 name == "unsigned long long" || name == "double" || name == "long double" ||
                 name == "size_t")
            builtin->size = 8;
        else
            return nullptr;
        if (name.rfind("unsigned", 0) == 0 || name == "size_t" || name == "bool")
            builtin->is_signed = false;
        return builtin;
    }

    void debugger::refresh_modules() {
        invalidate_frames();
        if (is_exited()) {
            return;
        }
        m_modules.refresh(m_pid, m_prog_name, m_load_address, m_elf, m_debug);
        m_breakpoints.discard_unmapped();
        resolve_pending_breakpoints();
    }

} // namespace scdbg
