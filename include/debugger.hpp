#ifndef SCDBG_DEBUGGER_HPP
#define SCDBG_DEBUGGER_HPP

#include "breakpoint.hpp"
#include "command.hpp"
#include "context.hpp"
#include "elf_image.hpp"
#include "module.hpp"
#include "symbol.hpp"
#include "target.hpp"
#include "unwinder.hpp"

#include <csignal>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <sys/types.h>
#include <unordered_map>
#include <utility>
#include <vector>

namespace scdbg {
    class debugger {
    public:
        debugger(std::string prog_name = "", std::unique_ptr<target> t = nullptr,
                 bool attached = false, std::vector<std::string> program_args = {});
        ~debugger();

        void set_pid_hook(std::function<void(pid_t, bool)> hook) { m_pid_hook = std::move(hook); }

        // 启动被调试进程（等待 exec stop 或 attach 的初始 stop）。
        void start();
        bool load_file(const std::string &path);
        bool run_program(const std::vector<std::string> &args = {});
        void run_interactive();
        bool run_batch_stdin();

        // 命令入口：execute_command 负责异常兜底，handle_command 只做分发。
        bool execute_command(const std::string &line);
        bool finish_command_input();
        bool handle_command(const std::string &line);
        bool source_file(const std::string &path);
        std::vector<std::string> complete_line(const std::string &line) const;
        std::string prompt_string() const;
        const debugger_config &config() const { return m_config; }

        void continue_execution();

        // 继续执行并把指定信号投递给 inferior。
        void pass_signal(int signo);

        bool set_breakpoint_at_address(std::uintptr_t addr, bool silent = false);
        bool set_breakpoint_at_rva(std::uint64_t offset);
        bool set_breakpoint_at_function(const std::string &name);
        bool set_breakpoint_at_source_line(const std::string &file, unsigned line);

        bool step_over_breakpoint();

        // Registers access
        void dump_registers();

        // Memory access
        std::uint64_t read_memory(std::uint64_t address);
        bool try_read_memory(std::uint64_t address, std::uint64_t &value);
        bool read_bytes(std::uint64_t address, void *buffer, std::size_t length);
        void write_memory(std::uint64_t address, std::uint64_t value);

        // PC
        std::uint64_t get_pc();
        void set_pc(std::uint64_t pc);

        void wait_for_signal();

        // Source queries take and return runtime addresses, for every loaded module.
        function_info get_function_from_pc(std::uint64_t runtime_pc);
        source_line get_line_entry_from_pc(std::uint64_t runtime_pc);
        std::vector<debug_variable> variables_at(std::uint64_t runtime_pc,
                                                 std::uint64_t frame_base);

        void initialise_load_address();
        std::uint64_t offset_load_address(std::uint64_t addr) const;
        std::uint64_t offset_dwarf_address(std::uint64_t addr) const;

        void print_source(const std::string &file_name, unsigned line,
                          unsigned n_lines_context = 2);

        void handle_sigtrap(const stop_event &event);

        void single_step_instruction();
        void single_step_instruction_with_breakpoint_check();
        void step_over_instruction();
        void step_out();
        void step_in();
        void step_over();

        void remove_breakpoint(std::uintptr_t addr);

        void print_backtrace();

        // pwndbg-style helpers shared with the pwn command layer.
        void print_pie();
        void print_libc();
        void print_canary();
        bool module_base_for(std::uint64_t runtime_addr, std::uintptr_t &base) const;

        // One physical-frame snapshot per stopped target state, shared by every consumer.
        const unwind_result &stack_frames();
        std::vector<inline_function> inline_frames_at(std::uint64_t runtime_pc);
        void invalidate_frames();

        std::uint64_t get_offset_pc();

        std::vector<symbol> lookup_symbol(const std::string &name);

        // Type lookup is scoped to the current PC's module first, then builtins.
        std::shared_ptr<type_info> lookup_type(const std::string &name);

        // 把运行时地址符号化成 "name+offset"；DWARF 优先，ELF 符号兜底。
        std::string symbolize(std::uint64_t runtime_addr);

        target &get_target() { return *m_target; }
        const scdbg::elf_image &main_elf() const { return m_elf; }
        std::uint64_t load_address() const { return m_load_address; }
        std::vector<memory_region> regions() const { return m_target->regions(); }
        pid_t get_pid() const { return m_pid; }
        bool dwarf_ok() const;
        bool dwarf_ok_at(std::uint64_t runtime_pc) const;
        bool is_exited() const { return !m_target || m_exited || m_detached; }
        bool has_file() const { return !m_prog_name.empty() && m_elf.valid(); }
        bool is_attached() const { return m_attached; }
        int exit_code() const { return m_exit_code; }
        bool should_quit() const { return m_quit; }

    private:
        friend struct debugger_commands;
        static std::string addr_string(std::uint64_t addr);
        void refresh_modules();
        void terminate_inferior();
        void clear_breakpoints();
        std::vector<std::uintptr_t> function_addresses(const std::string &name);
        void resolve_pending_breakpoints();
        void ensure_loader_breakpoint();
        void process_breakpoint_hits(const std::vector<int> &ids, std::uintptr_t pc, bool watch);
        void resume_execution(signal_delivery delivery);
        void on_stop();
        bool configure_setting(const std::vector<std::string> &args);
        bool set_logging(bool enable);
        void load_init_file();

        struct log_sink;

        std::string m_prog_name;
        std::vector<std::string> m_program_args;
        std::function<void(pid_t, bool)> m_pid_hook;
        std::unique_ptr<target> m_target;
        pid_t m_pid{-1};

        breakpoint_manager m_breakpoints;
        int m_loader_breakpoint{0};
        bool m_auto_resume{false};
        bool m_user_breakpoint_stop{false};
        std::vector<int> m_stop_breakpoints;
        bool m_stepping_breakpoint{false};
        bool m_interrupted_step{false};
        int m_defining_commands{0};
        std::vector<std::string> m_command_lines;

        std::shared_ptr<debug_info> m_debug;
        scdbg::elf_image m_elf;
        address_space m_modules;

        std::uint64_t m_load_address{0};

        bool m_attached{false};
        bool m_detached{false};
        bool m_exited{false};
        bool m_started{false};
        int m_exit_code{0};
        int m_term_signal{0};
        bool m_quit{false};

        stop_event m_last_stop;
        unwind_result m_frame_cache;
        bool m_frames_valid{false};

        command_registry m_commands;
        debugger_config m_config;
        std::unique_ptr<log_sink> m_log_sink;
        int m_source_depth{0};
    };

    void register_debugger_commands(command_registry &reg);
} // namespace scdbg

#endif
