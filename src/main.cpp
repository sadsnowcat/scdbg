#include <csignal>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <limits.h>
#include <memory>
#include <string>
#include <sys/ptrace.h>
#include <unistd.h>
#include <vector>

#include "cli.hpp"
#include "debugger.hpp"

#ifndef SCDBG_VERSION
#define SCDBG_VERSION "version unavailable"
#endif

using namespace scdbg;

namespace {
    // Ctrl-C 在目标运行时会同时发给调试器和目标。目标被 ptrace 跟踪，
    // 所以 SIGINT 会变成一次 ptrace stop；这里只需保证调试器不被杀掉。
    // 对 attach 的进程，它不在调试器的前台进程组里，收不到终端 SIGINT，
    // 因此由 handler 主动发 SIGSTOP。
    volatile sig_atomic_t g_target_pid = -1;
    volatile sig_atomic_t g_stop_on_sigint = 0;

    void on_sigint(int) {
        if (g_stop_on_sigint && g_target_pid > 0) {
            ::kill(static_cast<pid_t>(g_target_pid), SIGSTOP);
        }
    }

    void install_sigint_handler() {
        struct sigaction action {};
        action.sa_handler = on_sigint;
        sigemptyset(&action.sa_mask);
        action.sa_flags = 0; // 不要 SA_RESTART，让 waitpid 能返回 EINTR
        sigaction(SIGINT, &action, nullptr);
    }

    std::string resolve_executable(pid_t pid) {
        const std::string link = "/proc/" + std::to_string(pid) + "/exe";
        char buffer[PATH_MAX];
        const ssize_t length = readlink(link.c_str(), buffer, sizeof(buffer) - 1);
        if (length <= 0) {
            return "";
        }
        std::string path(buffer, static_cast<std::size_t>(length));
        const std::string deleted = " (deleted)";
        if (path.size() > deleted.size() &&
            path.compare(path.size() - deleted.size(), deleted.size(), deleted) == 0) {
            path.resize(path.size() - deleted.size());
        }
        return path;
    }

    int run_session(debugger &dbg, const cli_options &opts) {
        dbg.set_pid_hook([](pid_t pid, bool stop_on_sigint) {
            g_target_pid = pid;
            g_stop_on_sigint = stop_on_sigint ? 1 : 0;
        });

        if (!dbg.is_exited()) {
            dbg.start();
        }

        bool ok = true;
        for (const auto &command : opts.commands) {
            if (!dbg.execute_command(command)) {
                ok = false;
            }
            if (dbg.should_quit()) {
                break;
            }
        }

        if (opts.batch && !dbg.should_quit()) {
            // 没有 -ex 时从 stdin 读命令；有 -ex 时只执行 -ex，避免阻塞。
            if (opts.commands.empty()) {
                if (!dbg.run_batch_stdin()) {
                    ok = false;
                }
            }
        } else if (!opts.batch && !dbg.should_quit()) {
            dbg.run_interactive();
        }

        if (!dbg.finish_command_input())
            ok = false;
        return ok ? 0 : 1;
    }
} // namespace

int main(int argc, char *argv[]) {
    const cli_options opts = parse_cli(argc, argv);

    if (!opts.ok) {
        std::cerr << "error: " << opts.error << "\n\n" << usage_text();
        return 2;
    }
    if (opts.help) {
        std::cout << usage_text();
        return 0;
    }
    if (opts.version) {
        std::cout << "scdbg " << SCDBG_VERSION << '\n';
        return 0;
    }

    install_sigint_handler();

    if (opts.attach_pid > 0) {
        const std::string executable = resolve_executable(opts.attach_pid);
        if (executable.empty()) {
            std::cerr << "error: cannot determine the executable for pid " << opts.attach_pid
                      << "\n";
            return 1;
        }

        std::string error;
        auto target = ptrace_target::attach(opts.attach_pid, error);
        if (!target) {
            std::cerr << "error: cannot attach to pid " << opts.attach_pid << ": " << error << "\n";
            return 1;
        }

        g_target_pid = opts.attach_pid;
        g_stop_on_sigint = 1;
        std::cout << "Attached to process " << opts.attach_pid << '\n';

        try {
            debugger dbg{executable, std::move(target), true};
            return run_session(dbg, opts);
        } catch (const std::exception &e) {
            std::cerr << "fatal: " << e.what() << '\n';
            return 1;
        }
    }

    if (opts.program.empty()) {
        try {
            debugger dbg;
            return run_session(dbg, opts);
        } catch (const std::exception &e) {
            std::cerr << "fatal: " << e.what() << '\n';
            return 1;
        }
    }

    std::vector<std::string> target_args;
    target_args.push_back(opts.program);
    for (const auto &arg : opts.program_args) {
        target_args.push_back(arg);
    }

    std::vector<char *> target_argv;
    for (auto &arg : target_args) {
        target_argv.push_back(const_cast<char *>(arg.c_str()));
    }
    target_argv.push_back(nullptr);

    const pid_t pid = fork();
    if (pid == 0) {
        if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) == -1) {
            std::perror("ptrace");
            _exit(127);
        }
        execv(opts.program.c_str(), target_argv.data());
        std::perror(("cannot execute " + opts.program).c_str());
        _exit(127);
    }

    if (pid < 0) {
        std::perror("fork");
        return 1;
    }

    g_target_pid = pid;
    std::cout << "Started debugging process " << pid << '\n';

    try {
        debugger dbg{opts.program, std::unique_ptr<target>(new ptrace_target(pid)), false,
                     opts.program_args};
        return run_session(dbg, opts);
    } catch (const std::exception &e) {
        std::cerr << "fatal: " << e.what() << '\n';
        ::kill(pid, SIGKILL);
        return 1;
    }
}
