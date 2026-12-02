#include "cli.hpp"

#include <cerrno>
#include <climits>
#include <cstdlib>

namespace scdbg {
    namespace {
        bool parse_pid(const std::string &text, pid_t &out) {
            if (text.empty()) {
                return false;
            }
            errno = 0;
            char *end = nullptr;
            const long value = std::strtol(text.c_str(), &end, 10);
            if (errno == ERANGE || end == text.c_str() || end == nullptr || *end != '\0' ||
                value <= 0 || value > INT_MAX) {
                return false;
            }
            out = static_cast<pid_t>(value);
            return true;
        }
    } // namespace

    std::string usage_text() {
        return "Usage: scdbg [OPTIONS] [PROGRAM [ARGS...]]\n"
               "       scdbg [OPTIONS] --args PROGRAM [ARGS...]\n"
               "       scdbg [OPTIONS] -- PROGRAM [ARGS...]\n"
               "       scdbg [OPTIONS] --attach PID\n"
               "\n"
               "Options:\n"
               "  --batch, -batch         Run non-interactively: execute -ex commands (or\n"
               "                          read commands from stdin) and exit.\n"
               "  -ex, --command CMD      Execute CMD after the target starts. Repeatable.\n"
               "  -p, --attach PID        Attach to a running process instead of starting one.\n"
               "  --args PROGRAM [ARGS]   Everything after --args is the target and its args.\n"
               "  -h, --help              Show this help.\n"
               "  -V, --version           Show version.\n"
               "\n"
               "Examples:\n"
               "  scdbg\n"
               "  scdbg ./build/hello\n"
               "  scdbg --batch -ex 'file ./build/hello' -ex 'break main' -ex run\n"
               "  scdbg --batch -ex 'break main' -ex c -ex 'bt' --args ./build/hello\n"
               "  printf 'break main\\nc\\n' | scdbg --batch ./build/hello\n"
               "  scdbg --batch -ex 'register read rip' -ex detach --attach 1234\n";
    }

    cli_options parse_cli(int argc, char *argv[]) {
        cli_options out;
        bool have_program = false;

        for (int i = 1; i < argc; ++i) {
            std::string arg = argv[i];

            if (!have_program) {
                if (arg == "--" || arg == "--args") {
                    if (out.attach_pid > 0) {
                        out.ok = false;
                        out.error = "cannot specify a program together with --attach";
                        return out;
                    }
                    if (i + 1 >= argc) {
                        out.ok = false;
                        out.error = "missing program after " + arg;
                        return out;
                    }
                    out.program = argv[++i];
                    have_program = true;
                    for (++i; i < argc; ++i) {
                        out.program_args.push_back(argv[i]);
                    }
                    return out;
                }

                if (arg == "-h" || arg == "--help") {
                    out.help = true;
                    continue;
                }
                if (arg == "-V" || arg == "--version") {
                    out.version = true;
                    continue;
                }
                if (arg == "--batch" || arg == "-batch") {
                    out.batch = true;
                    continue;
                }
                if (arg == "-ex" || arg == "--command" || arg.rfind("--command=", 0) == 0) {
                    std::string command;
                    if (arg == "-ex" || arg == "--command") {
                        if (i + 1 >= argc) {
                            out.ok = false;
                            out.error = "missing command after " + arg;
                            return out;
                        }
                        command = argv[++i];
                    } else {
                        command = arg.substr(10); // strlen("--command=")
                    }
                    out.commands.push_back(command);
                    continue;
                }

                if (arg == "-p" || arg == "--attach" || arg == "--pid" ||
                    arg.rfind("--attach=", 0) == 0 || arg.rfind("--pid=", 0) == 0) {
                    if (out.attach_pid > 0) {
                        out.ok = false;
                        out.error = "--attach specified more than once";
                        return out;
                    }
                    std::string value;
                    if (arg == "-p" || arg == "--attach" || arg == "--pid") {
                        if (i + 1 >= argc) {
                            out.ok = false;
                            out.error = "missing pid after " + arg;
                            return out;
                        }
                        value = argv[++i];
                    } else {
                        value = arg.substr(arg.find('=') + 1);
                    }
                    if (!parse_pid(value, out.attach_pid)) {
                        out.ok = false;
                        out.error = "invalid pid: " + value;
                        return out;
                    }
                    continue;
                }

                if (!arg.empty() && arg[0] == '-') {
                    out.ok = false;
                    out.error = "unknown option: " + arg;
                    return out;
                }

                if (out.attach_pid > 0) {
                    out.ok = false;
                    out.error = "cannot specify a program together with --attach";
                    return out;
                }

                out.program = arg;
                have_program = true;
                continue;
            }

            // 程序名之后的所有参数都交给被调试程序。
            out.program_args.push_back(arg);
        }

        return out;
    }
} // namespace scdbg
