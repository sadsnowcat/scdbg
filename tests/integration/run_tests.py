#!/usr/bin/env python3
"""Integration tests for scdbg.

The harness compiles its own fixtures into a temporary directory, so it works
with both the CMake build and a manually built binary:

    python3 tests/integration/run_tests.py --scdbg ./build/scdbg

Every test drives the debugger in --batch mode and asserts on the combined
output. Addresses from PIE targets are intentionally never asserted exactly.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time

SOURCES = {
    "types": 'struct node { int val; struct node *next; };\nstruct pair { int a; char b; };\nint global = 123;\n\nint main() {\n    struct node n2 = {2, nullptr};\n    struct node n1 = {1, &n2};\n    int arr[4] = {10, 20, 30, 40};\n    int x = 42;\n    struct pair p = {7, \'x\'};\n    char msg[16] = "hello";\n    asm volatile("" ::: "memory");\n    return x + arr[1] + n1.next->val + p.a + (int)msg[0] + global;\n}\n',
    "types_ext": textwrap.dedent(
        """\
        struct flags {
            unsigned a : 3;
            unsigned b : 6;
            int c : 5;
        };
        struct packet {
            int kind;
            union {
                unsigned int raw;
                struct {
                    unsigned short lo;
                    unsigned short hi;
                };
            };
        };
        int main() {
            int mat[2][3] = {{1, 2, 3}, {4, 5, 6}};
            struct flags f = {5, 42, -3};
            struct packet pkt{};
            pkt.kind = 7;
            pkt.lo = 0x3456;
            pkt.hi = 0x1234;
            asm volatile("" ::: "memory");
            return mat[1][2] + (int)f.a + (int)f.b + f.c + pkt.kind + pkt.lo;
        }
        """
    ),
    "inline_vars": textwrap.dedent(
        """\
        extern "C" __attribute__((noinline)) int inline_sink(int v) {
            asm volatile("" : "+r"(v));
            return v + 1;
        }
        __attribute__((always_inline)) inline int inline_leaf(int p) {
            volatile int inner_local = p * 10 + 7;
            int s = inline_sink(inner_local);
            return s + inner_local;
        }
        extern "C" __attribute__((noinline)) int inline_caller(int arg) {
            volatile int outer_local = arg + 100;
            return inline_leaf(arg) + outer_local;
        }
        int main() { return inline_caller(3); }
        """
    ),
    "heap_demo": textwrap.dedent(
        """\
        #include <cerrno>
        #include <cstdlib>
        #include <cstring>
        int main() {
            void *a = std::malloc(0x20);
            void *b = std::malloc(0x20);
            void *c = std::malloc(0x500);
            char *guard = static_cast<char *>(std::malloc(0x20));
            std::strcpy(guard, "HELLO_HEAP");
            std::free(a);
            std::free(b);
            std::free(c);
            errno = EACCES;
            asm volatile("" ::: "memory");
            return guard[0] + errno;
        }
        """
    ),
    "cfi_trap": 'extern "C" __attribute__((noinline)) int cfi_trap_deeper(int x) {\n    asm volatile("int3");\n    return x + 1;\n}\nextern "C" __attribute__((noinline)) int cfi_trap_outer(int x) {\n    int result = cfi_trap_deeper(x);\n    return result + 1;\n}\nint main() { return cfi_trap_outer(3); }\n',
    "cfi_recursive": 'extern "C" __attribute__((noinline)) int cfi_recurse(int n) {\n    int result = n;\n    if (n) result += cfi_recurse(n - 1);\n    asm volatile("" : "+r"(result));\n    return result;\n}\nint main() { return cfi_recurse(3); }\n',
    "cfi_signal": '#include <csignal>\nextern "C" __attribute__((noinline)) void cfi_signal_stop() { asm volatile("" ::: "memory"); }\nextern "C" __attribute__((noinline)) void cfi_signal_handler(int) { cfi_signal_stop(); }\nint main() { std::signal(SIGUSR1, cfi_signal_handler); std::raise(SIGUSR1); return 0; }\n',
    "cfi_values": 'extern "C" __attribute__((noinline)) long cfi_values(int x) {\n    volatile long local = 0x1234;\n    asm volatile("" ::: "memory");\n    return local + x;\n}\nint main() { return cfi_values(7); }\n',
    "cfi_inline": 'extern "C" __attribute__((noinline)) int cfi_sink(int x) { asm volatile("" : "+r"(x)); return x; }\n__attribute__((always_inline)) inline int inline_inner(int x) { int result = cfi_sink(x); return result + 1; }\n__attribute__((always_inline)) inline int inline_outer(int x) { return inline_inner(x) + 2; }\nextern "C" __attribute__((noinline)) int cfi_outer(int x) { return inline_outer(x) + 3; }\nint main(int argc, char**) { return cfi_outer(argc); }\n',
    "dw5_recursive": '__attribute__((noinline)) int recurse(int n) {\n    int value = n;\n    if (n) value += recurse(n - 1);\n    return value;\n}\nint main() { return recurse(2); }\n',
    "dw5_framebase": 'int main() {\n    int value = 77;\n    return value;\n}\n',
    "dw5_values": 'int main() {\n    static int counter = 77;\n    int *p = &counter;\n    int value = *p;\n    return value;\n}\n',
    "dw5_plugin": 'extern "C" int plugin_tick() {\n    int value = 41;\n    ++value;\n    return value;\n}\n',
    "bp_fault": textwrap.dedent(
        """\
        extern "C" void fault();
        asm(".text\\n.global fault\\n.type fault,@function\\n"
            "fault: movl $7, 0\\nret\\n.size fault,.-fault\\n");
        int main() { fault(); return 0; }
        """
    ),
    "bp_line": 'volatile int watched = 0;\nint main() {\n    watched = 1; watched = 2;\n    return 0;\n}\n',
    "bp_store": textwrap.dedent(
        """\
        #include <cstdio>
        extern "C" { volatile int watched = 0; void store_once(); }
        asm(".text\\n.global store_once\\n.type store_once,@function\\n"
            "store_once: movl $7, watched(%rip)\\nret\\n.size store_once,.-store_once\\n");
        int main() { store_once(); std::printf("store=%d\\n", watched); return 0; }
        """
    ),
    "bp_plugin": 'extern "C" int plugin_tick() { return 42; }\n',
    "bp_dlopen_pair": textwrap.dedent(
        """\
        #include <dlfcn.h>
        #include <cstdio>
        int main(int argc, char **argv) {
            if (argc != 3) return 1;
            void *a = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
            void *b = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
            if (!a || !b) return 2;
            auto first = reinterpret_cast<int(*)()>(dlsym(a, "plugin_tick"));
            auto second = reinterpret_cast<int(*)()>(dlsym(b, "plugin_tick"));
            if (!first || !second || first() != 42 || second() != 42) return 3;
            dlclose(a); dlclose(b);
            std::puts("pair-done");
            return 0;
        }
        """
    ),
    "bp_dlopen": textwrap.dedent(
        """\
        #include <dlfcn.h>
        #include <cstdio>
        int main(int argc, char **argv) {
            if (argc != 2) return 1;
            for (int i = 0; i < 2; ++i) {
                void *handle = dlopen(argv[1], RTLD_NOW);
                if (!handle) return 2;
                auto tick = reinterpret_cast<int(*)()>(dlsym(handle, "plugin_tick"));
                if (!tick || tick() != 42) return 3;
                if (dlclose(handle)) return 4;
            }
            std::puts("dlopen-done");
            return 0;
        }
        """
    ),
    "bp_loop": textwrap.dedent(
        """\
        #include <cstdio>
        volatile int watched = 0;
        extern "C" __attribute__((noinline)) void tick(int n) {
            asm volatile("" : : "r"(n) : "memory");
            watched = n;
        }
        int main() {
            for (int i = 1; i <= 4; ++i) tick(i);
            std::printf("done=%d\\n", watched);
            return 0;
        }
        """
    ),
    "hello": textwrap.dedent(
        """\
        #include <cstdio>
        int main() {
            int x = 1;
            x += 2;
            std::printf("hello %d\\n", x);
            return 0;
        }
        """
    ),
    "nested": textwrap.dedent(
        """\
        int c(int x) {
            int y = x * 2;
            return y + 1;
        }
        int b(int x) {
            int z = c(x);
            return z;
        }
        int main() {
            int a = 7;
            return b(a);
        }
        """
    ),
    "crash": textwrap.dedent(
        """\
        int main() {
            int *p = nullptr;
            return *p;
        }
        """
    ),
    "args": textwrap.dedent(
        """\
        #include <cstdio>
        int main(int argc, char **argv) {
            std::printf("argc=%d\\n", argc);
            for (int i = 1; i < argc; ++i) std::printf("arg%d=%s\\n", i, argv[i]);
            return 0;
        }
        """
    ),
    "sleepy": textwrap.dedent(
        """\
        #include <sys/prctl.h>
        #include <unistd.h>
        int main() {
        #ifdef PR_SET_PTRACER
            prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
        #endif
            for (;;) pause();
        }
        """
    ),
    "strings": textwrap.dedent(
        """\
        char message[] = "hello-scdbg";
        int main() { return message[0] == 'h' ? 0 : 1; }
        """
    ),
    "sigwait": textwrap.dedent(
        """\
        #include <csignal>
        #include <cstdio>
        volatile sig_atomic_t got = 0;
        void handler(int) { got = 1; }
        int main() {
            std::signal(SIGUSR1, handler);
            while (!got) { }
            std::printf("got signal\\n");
            return 0;
        }
        """
    ),
}

DWARF4 = ["-g", "-O0", "-gdwarf-4", "-fno-omit-frame-pointer"]


class Harness:
    def __init__(self, scdbg, cxx, workdir, require_disasm=False):
        self.scdbg = scdbg
        self.cxx = cxx
        self.workdir = workdir
        self.require_disasm = require_disasm
        self.programs = {}
        self.sources = {}

    def build(self, name, source_name, flags):
        source = SOURCES[source_name]
        source_path = os.path.join(self.workdir, name + ".cpp")
        executable = os.path.join(self.workdir, name)
        with open(source_path, "w", encoding="utf-8") as handle:
            handle.write(source)

        command = [self.cxx, "-std=c++14", source_path, "-o", executable] + flags
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode != 0:
            raise RuntimeError(
                "failed to compile %s:\n%s\n%s" % (name, " ".join(command), result.stderr)
            )

        self.programs[name] = executable
        self.sources[name] = source_path
        return executable

    def run(self, program, commands=None, program_args=None, stdin=None, timeout=30):
        argv = [self.scdbg, "--batch"]
        for command in commands or []:
            argv += ["-ex", command]
        argv += ["--args", program] + list(program_args or [])

        env = os.environ.copy()
        env["DEBUGINFOD_URLS"] = ""  # Regressions use local fixtures, never remote debug servers.
        env.setdefault("ASAN_OPTIONS", "detect_leaks=0")
        try:
            result = subprocess.run(
                argv,
                input=stdin,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                env=env,
            )
        except subprocess.TimeoutExpired as error:
            output = error.stdout or ""
            if isinstance(output, bytes):
                output = output.decode("utf-8", "replace")
            return 124, output
        return result.returncode, result.stdout

    def run_attach(self, pid, commands=None, stdin=None, timeout=30):
        argv = [self.scdbg, "--batch"]
        for command in commands or []:
            argv += ["-ex", command]
        argv += ["--attach", str(pid)]

        env = os.environ.copy()
        env["DEBUGINFOD_URLS"] = ""
        env.setdefault("ASAN_OPTIONS", "detect_leaks=0")
        try:
            result = subprocess.run(
                argv,
                input=stdin,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                env=env,
            )
        except subprocess.TimeoutExpired as error:
            output = error.stdout or ""
            if isinstance(output, bytes):
                output = output.decode("utf-8", "replace")
            return 124, output
        return result.returncode, result.stdout

    def run_raw(self, arguments, timeout=30):
        env = os.environ.copy()
        env.setdefault("ASAN_OPTIONS", "detect_leaks=0")
        result = subprocess.run(
            [self.scdbg] + arguments,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            env=env,
        )
        return result.returncode, result.stdout + result.stderr


def require(condition, message, output):
    if not condition:
        raise AssertionError(message + "\n--- debugger output ---\n" + output)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scdbg", required=True, help="path to the scdbg binary")
    parser.add_argument("--cxx", default=os.environ.get("CXX", "g++"))
    parser.add_argument("--filter", default="", help="only run tests whose name contains this")
    parser.add_argument(
        "--require-disasm",
        action="store_true",
        help="fail if the binary was built without Capstone",
    )
    parser.add_argument("--keep", action="store_true", help="keep the temporary fixture directory")
    args = parser.parse_args()

    scdbg = os.path.abspath(args.scdbg)
    if not os.path.isfile(scdbg):
        print("error: scdbg binary not found: %s" % scdbg)
        return 1

    workdir = tempfile.mkdtemp(prefix="scdbg-tests-")
    harness = Harness(scdbg, args.cxx, workdir, require_disasm=args.require_disasm)

    try:
        cfi_programs = []
        for case in range(20):
            depth = 2 + case // 4
            source = 'volatile int cfi_seed = 7;\n'
            source += 'extern "C" __attribute__((noinline)) int cfi_leaf(int x) {\n    volatile int scratch[8] = {};\n    scratch[0] = x;\n    asm volatile("" ::: "memory");\n    return scratch[0] + 1;\n}\n'
            previous = "cfi_leaf"
            for level in range(1, depth + 1):
                name = "cfi_level%d" % level
                source += 'extern "C" __attribute__((noinline)) int %s(int x) {\n    int result = %s(x);\n    asm volatile("" : "+r"(result));\n    return result + %d;\n}\n' % (name, previous, level)
                previous = name
            source += 'int main() { return %s(cfi_seed); }\n' % previous
            key = "cfi_case_%02d" % case
            SOURCES[key] = source
            flags = ["-g", "-gdwarf-5", "-fno-optimize-sibling-calls",
                     "-O0" if case % 4 < 2 else "-O2",
                     "-fno-omit-frame-pointer" if case % 4 == 0 else "-fomit-frame-pointer"]
            flags += ["-no-pie", "-fno-pie"] if case % 2 == 0 else ["-fPIE", "-pie"]
            cfi_programs.append((harness.build(key, key, flags), depth))
        harness.build("cfi_values", "cfi_values", ["-g", "-O0", "-fomit-frame-pointer"])
        harness.build("cfi_trap", "cfi_trap", ["-g", "-O0", "-fomit-frame-pointer"])
        harness.build("cfi_recursive", "cfi_recursive", ["-g", "-O2", "-fomit-frame-pointer", "-fno-optimize-sibling-calls"])
        harness.build("cfi_stripped", "cfi_case_02", ["-g0", "-O2", "-fomit-frame-pointer",
                      "-fno-optimize-sibling-calls", "-no-pie", "-fno-pie"])
        stripped_symbols = subprocess.check_output(["nm", harness.programs["cfi_stripped"]], text=True)
        stripped_leaf = int(re.search(r"^([0-9a-f]+) \w cfi_leaf$", stripped_symbols, re.M)[1], 16)
        subprocess.run(["strip", "--strip-all", harness.programs["cfi_stripped"]], check=True)
        harness.build("cfi_signal", "cfi_signal", ["-g", "-O2", "-fomit-frame-pointer", "-fno-optimize-sibling-calls"])
        harness.build("cfi_nocfi", "cfi_case_03", ["-g0", "-O0", "-fno-omit-frame-pointer",
                      "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-fcf-protection=none", "-no-pie", "-fno-pie"])
        subprocess.run(["objcopy", "--remove-section=.eh_frame", "--remove-section=.eh_frame_hdr",
                        harness.programs["cfi_nocfi"]], check=True)
        harness.build("cfi_inline", "cfi_inline", ["-g", "-O2", "-fomit-frame-pointer", "-fno-optimize-sibling-calls"])
        harness.build("types", "types", ["-g", "-O0", "-fno-omit-frame-pointer"])
        harness.build("types_ext", "types_ext", ["-g", "-O0", "-fno-omit-frame-pointer"])
        harness.build("types_ext_dw3", "types_ext", ["-g", "-gdwarf-3", "-O0", "-fno-omit-frame-pointer"])
        harness.build("inline_vars", "inline_vars", ["-g", "-O2", "-fomit-frame-pointer", "-fno-optimize-sibling-calls"])
        harness.build("heap_demo", "heap_demo", ["-g", "-O0", "-fno-omit-frame-pointer"])
        harness.build("hello_dwarf4", "hello", DWARF4)
        harness.build("bp_loop", "bp_loop", DWARF4)
        harness.build("bp_store", "bp_store", DWARF4 + ["-no-pie", "-fno-pie"])
        harness.build("bp_fault", "bp_fault", DWARF4)
        harness.build("bp_line", "bp_line", DWARF4 + ["-no-pie", "-fno-pie"])
        harness.build("bp_plugin.so", "bp_plugin", DWARF4 + ["-shared", "-fPIC"])
        harness.build("bp_plugin2.so", "bp_plugin", DWARF4 + ["-shared", "-fPIC"])
        harness.build("bp_dlopen", "bp_dlopen", DWARF4 + ["-ldl"])
        harness.build("bp_dlopen_pair", "bp_dlopen_pair", DWARF4 + ["-ldl"])
        harness.build("bp_loop_nopie", "bp_loop", DWARF4 + ["-no-pie", "-fno-pie"])
        harness.build("hello_nopie", "hello", DWARF4 + ["-no-pie", "-fno-pie"])
        harness.build("hello_dwarf5", "hello", ["-g", "-O0", "-gdwarf-5"])
        harness.build("nested_dwarf5", "nested", ["-g", "-O0", "-gdwarf-5", "-fno-omit-frame-pointer"])
        harness.build("nested_default", "nested", ["-g", "-O0", "-fno-omit-frame-pointer"])
        harness.build("nested_dwarf5_nopie", "nested", ["-g", "-O0", "-gdwarf-5", "-no-pie", "-fno-pie"])
        harness.build("nested_separate", "nested", ["-g", "-O0", "-gdwarf-5"])
        harness.build("dw5_values", "dw5_values", ["-g", "-O0", "-gdwarf-5"])
        harness.build("dw5_framebase", "dw5_framebase", ["-g", "-O0", "-gdwarf-5", "-fno-omit-frame-pointer", "-no-pie"])
        fb_source = harness.sources["dw5_framebase"]
        fb_asm = fb_source + ".s"
        subprocess.run([args.cxx, "-S", "-g", "-O0", "-gdwarf-5", "-fno-omit-frame-pointer",
                        "-no-pie", fb_source, "-o", fb_asm], check=True)
        with open(fb_asm, encoding="utf-8") as handle:
            assembly = handle.read()
        # Equivalent valid location descriptions: CFA-20 == rbp-4 on x86-64.
        # This exercises the register frame-base emitted by other compilers.
        assembly, bases = re.subn(r"(\.byte\s+)0x9c\b", r"\g<1>0x56", assembly)
        assembly, offsets = re.subn(r"(\.sleb128\s+)-20\b", r"\g<1>-4", assembly)
        if bases != 1 or offsets != 1:
            raise RuntimeError("frame-base fixture assembly shape changed")
        with open(fb_asm, "w", encoding="utf-8") as handle:
            handle.write(assembly)
        subprocess.run([args.cxx, "-no-pie", fb_asm, "-o", harness.programs["dw5_framebase"]], check=True)
        harness.build("dw5_recursive", "dw5_recursive", ["-g", "-O0", "-gdwarf-5", "-fno-omit-frame-pointer", "-no-pie"])
        rec_asm = harness.sources["dw5_recursive"] + ".s"
        subprocess.run([args.cxx, "-S", "-g", "-O0", "-gdwarf-5", "-fno-omit-frame-pointer",
                        "-no-pie", harness.sources["dw5_recursive"], "-o", rec_asm], check=True)
        with open(rec_asm, encoding="utf-8") as handle:
            assembly = handle.read()
        assembly = re.sub(r"(\.byte\s+)0x9c\b", r"\g<1>0x56", assembly)
        assembly = re.sub(r"(\.sleb128\s+)(-\d+)\b",
                          lambda m: m[1] + str(int(m[2]) + 16), assembly)
        with open(rec_asm, "w", encoding="utf-8") as handle:
            handle.write(assembly)
        subprocess.run([args.cxx, "-no-pie", rec_asm, "-o", harness.programs["dw5_recursive"]], check=True)
        harness.build("dw5_plugin.so", "dw5_plugin", ["-g", "-O0", "-gdwarf-5", "-shared", "-fPIC"])
        separate = harness.programs["nested_separate"]
        subprocess.run(["objcopy", "--only-keep-debug", separate, separate + ".debug"], check=True)
        subprocess.run(["strip", "--strip-debug", separate], check=True)
        subprocess.run(["objcopy", "--add-gnu-debuglink=" + separate + ".debug", separate], check=True)
        harness.build("hello_nodebug", "hello", ["-g0", "-O0"])
        harness.build("nested", "nested", DWARF4)
        harness.build("crash", "crash", DWARF4)
        harness.build("args", "args", DWARF4)
        harness.build("sleepy", "sleepy", DWARF4)
        harness.build("sigwait", "sigwait", DWARF4)
        harness.build("strings_nopie", "strings", DWARF4 + ["-no-pie", "-fno-pie"])
    except Exception as error:  # noqa: BLE001 - setup failure should be reported verbatim
        print("setup failed: %s" % error)
        if not args.keep:
            shutil.rmtree(workdir, ignore_errors=True)
        return 1

    hello = harness.programs["hello_dwarf4"]
    hello_nopie = harness.programs["hello_nopie"]
    hello_dwarf5 = harness.programs["hello_dwarf5"]
    hello_nodebug = harness.programs["hello_nodebug"]
    nested = harness.programs["nested"]
    nested_source = harness.sources["nested"]
    crash = harness.programs["crash"]
    args_program = harness.programs["args"]
    sleepy = harness.programs["sleepy"]
    sigwait = harness.programs["sigwait"]
    sigwait_source = harness.sources["sigwait"]
    strings_nopie = harness.programs["strings_nopie"]

    def test_help():
        code, output = harness.run_raw(["--help"])
        require(code == 0, "expected exit code 0", output)
        require("Usage:" in output, "missing usage text", output)

    def test_version():
        code, output = harness.run_raw(["--version"])
        require(code == 0, "expected exit code 0", output)
        require("scdbg" in output, "missing version string", output)

    def test_no_program():
        code, output = harness.run_raw(["--batch", "-ex", "run"])
        require(code == 1, "expected exit code 1 when running without file", output)
        require("no executable file specified" in output, "missing error message", output)

        code, output = harness.run_raw(
            [
                "--batch",
                "-ex",
                f"file {hello}",
                "-ex",
                "break main",
                "-ex",
                "run",
                "-ex",
                "n",
                "-ex",
                "c",
            ]
        )
        require(code == 0, "file + break + run + n + c failed", output)
        require("Reading symbols from" in output, "missing file load message", output)
        require("Hit breakpoint" in output, "breakpoint was not hit after run", output)
        require("exited with code 0" in output, "target did not exit cleanly", output)

        # Re-run after exit with arguments on a no-debug-info binary + verify n/s/ni work
        code, output = harness.run_raw(
            [
                "--batch",
                "-ex",
                f"file {hello_nodebug}",
                "-ex",
                "break main",
                "-ex",
                "r",
                "-ex",
                "n",
                "-ex",
                "s",
                "-ex",
                "ni",
                "-ex",
                "c",
            ]
        )
        require(code == 0, "no-debug file + r + n/s/ni failed", output)
        require("cannot step" not in output, "n/s should fall back to instruction stepping", output)
        require("exited with code 0" in output, "no-debug target did not exit cleanly", output)

    def test_basic_break():
        code, output = harness.run(hello, ["break main", "c"])
        require(code == 0, "expected exit code 0", output)
        require("Set breakpoint at address 0x" in output, "breakpoint was not set", output)
        require("Hit breakpoint" in output, "breakpoint was not hit", output)
        require("int x = 1;" in output, "source line was not shown", output)

    def test_empty_input_does_not_crash():
        code, output = harness.run(hello, [], stdin="\n\nc\n")
        require(code == 0, "expected exit code 0", output)
        require("exited with code 0" in output, "target did not exit", output)
        require("Assertion" not in output, "stl assertion fired", output)

    def test_duplicate_breakpoint():
        code, output = harness.run(
            hello, ["break main", "break main", "c", "register read rip"]
        )
        require(code == 0, "expected exit code 0", output)
        require("Breakpoint already set" in output, "duplicate was not reported", output)
        require(output.count("Hit breakpoint") == 1, "breakpoint was hit more than once", output)

    def test_invalid_line_number():
        code, output = harness.run(hello, ["break foo:abc"])
        require(code == 1, "expected exit code 1", output)
        require("invalid line number" in output, "missing error message", output)
        require("terminate" not in output, "debugger terminated", output)

    def test_unknown_register():
        code, output = harness.run(hello, ["register read nope"])
        require(code == 1, "expected exit code 1", output)
        require("unknown register" in output, "missing error message", output)

    def test_invalid_memory_read():
        code, output = harness.run(hello, ["memory read 0x1"])
        require(code == 1, "expected exit code 1", output)
        require("cannot read memory" in output, "missing error message", output)
        require("ffffffffffffffff" not in output, "error was reported as data", output)

    def test_invalid_breakpoint_address():
        code, output = harness.run(hello, ["break 0x1"])
        require(code == 1, "expected exit code 1", output)
        require("failed to set breakpoint" in output, "missing error message", output)
        require("Set breakpoint at address 0x1" not in output, "failure was reported as success", output)

    def test_exit_handling():
        code, output = harness.run(hello, ["c", "register read rip"])
        require(code == 1, "expected exit code 1", output)
        require("exited with code 0" in output, "exit was not reported", output)
        require("not being run" in output, "command after exit was not rejected", output)
        require("Unknown signal" not in output, "garbage signal was reported", output)

    def test_dwarf5_graceful():
        code, output = harness.run(hello_dwarf5, ["break main", "c"])
        require(code == 0, "expected exit code 0", output)
        require("int x = 1;" in output, "DWARF5 source view missing", output)
        require("disabled" not in output, "DWARF5 was downgraded", output)
        require("Hit breakpoint" in output, "DWARF5 breakpoint failed", output)
        require("format_error" not in output, "libelfin format_error leaked", output)
        require("terminate" not in output, "debugger terminated", output)

    def test_non_pie_base():
        code, output = harness.run(hello_nopie, ["break main", "c"])
        require(code == 0, "expected exit code 0", output)
        require(
            re.search(r"Set breakpoint at address 0x4[0-9a-f]+", output) is not None,
            "non-PIE breakpoint address is wrong",
            output,
        )
        require("Hit breakpoint" in output, "breakpoint was not hit", output)

    def test_no_debug_symbols():
        code, output = harness.run(hello_nodebug, ["break main", "c", "bt"])
        require(code == 0, "expected exit code 0", output)
        require("No DWARF debug information" in output, "address-only mode not reported", output)
        require("Hit breakpoint" in output, "ELF-symbol breakpoint failed", output)
        require(
            re.search(r"frame #0: 0x[0-9a-f]+ in main", output) is not None,
            "ELF-symbol backtrace failed",
            output,
        )

    def test_backtrace_alias():
        code, output = harness.run(nested, ["break c", "c", "bt"])
        require(code == 0, "expected exit code 0", output)
        for pattern in (
            r"frame #0: 0x[0-9a-f]+ in c",
            r"frame #1: 0x[0-9a-f]+ in b",
            r"frame #2: 0x[0-9a-f]+ in main",
        ):
            require(re.search(pattern, output) is not None, "missing " + pattern, output)

    def test_variables_alias():
        code, output = harness.run(nested, ["break c", "c", "next", "vars"])
        require(code == 0, "expected exit code 0", output)
        require("y @" in output, "variable y was not shown", output)
        require("0xe" in output, "y has the wrong value", output)

    def test_source_line_breakpoint():
        lines = SOURCES["nested"].splitlines()
        line = lines.index("    int y = x * 2;") + 1
        code, output = harness.run(nested, ["break %s:%d" % (nested_source, line), "c"])
        require(code == 0, "expected exit code 0", output)
        require("Hit breakpoint" in output, "source-line breakpoint was not hit", output)
        require("int y = x * 2;" in output, "wrong source line was shown", output)

    def test_source_line_suffix():
        lines = SOURCES["nested"].splitlines()
        line = lines.index("    int y = x * 2;") + 1
        code, output = harness.run(nested, ["break nested.cpp:%d" % line, "c"])
        require(code == 0, "expected exit code 0", output)
        require("Hit breakpoint" in output, "suffix match was not accepted", output)

    def test_decimal_address_breakpoint():
        code, output = harness.run(hello_nopie, ["symbol main"])
        require(code == 0, "symbol lookup failed", output)
        match = re.search(r"main func 0x([0-9a-fA-F]+)", output)
        require(match is not None, "could not parse main address", output)
        decimal = str(int(match.group(1), 16))

        code, output = harness.run(hello_nopie, ["break " + decimal, "c"])
        require(code == 0, "expected exit code 0", output)
        require("Hit breakpoint" in output, "decimal breakpoint was not hit", output)

    def test_star_address_breakpoint():
        code, output = harness.run(hello_nopie, ["symbol main"])
        require(code == 0, "symbol lookup failed", output)
        match = re.search(r"main func 0x([0-9a-fA-F]+)", output)
        require(match is not None, "could not parse main address", output)
        address = match.group(1)

        code, output = harness.run(hello_nopie, ["break *0x" + address, "c"])
        require(code == 0, "expected exit code 0", output)
        require(
            "Hit breakpoint at address 0x" + address in output,
            "break *0x... did not stop at the exact address",
            output,
        )

    def test_target_arguments():
        code, output = harness.run(args_program, ["c"], program_args=["one", "two"])
        require(code == 0, "expected exit code 0", output)
        require("arg1=one" in output, "first argument was not forwarded", output)
        require("arg2=two" in output, "second argument was not forwarded", output)

    def test_attach_detach():
        process = subprocess.Popen([sleepy])
        try:
            time.sleep(0.4)
            code, output = harness.run_attach(
                process.pid, ["register read rip", "bt", "detach"]
            )
            require(code == 0, "attach/detach failed", output)
            require("Attached to process" in output, "attach was not reported", output)
            require("Detached from process" in output, "detach was not reported", output)
            require(
                re.search(r"frame #0: 0x[0-9a-f]+", output) is not None,
                "backtrace after attach failed",
                output,
            )
            require(process.poll() is None, "target died during attach/detach", output)
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()

    def test_signal_delivery():
        lines = SOURCES["sigwait"].splitlines()
        line = lines.index("    while (!got) { }") + 1
        code, output = harness.run(
            sigwait, ["break %s:%d" % (sigwait_source, line), "c", "signal 10"]
        )
        require(code == 0, "signal delivery failed", output)
        require("got signal" in output, "target did not receive SIGUSR1", output)
        require("exited with code 0" in output, "target did not exit cleanly", output)

    def test_examine_memory():
        code, output = harness.run(hello, ["break main", "c", "x/2gx $rsp"])
        require(code == 0, "x command failed", output)
        require(
            re.search(r"0x[0-9a-f]+: 0x[0-9a-f]{16}", output) is not None,
            "x/2gx did not print two 8-byte values",
            output,
        )
        require("<invalid>" not in output, "x read invalid memory", output)

    def test_examine_string():
        code, output = harness.run(strings_nopie, ["symbol message"])
        require(code == 0, "symbol lookup failed", output)
        match = re.search(r"message object 0x([0-9a-fA-F]+)", output)
        require(match is not None, "could not parse message address", output)

        code, output = harness.run(strings_nopie, ["x/s 0x" + match.group(1)])
        require(code == 0, "x/s failed", output)
        require('"hello-scdbg"' in output, "x/s did not print the string", output)

    def test_search_memory():
        code, output = harness.run(hello, ["break main", "c", 'search "/bin/sh"'])
        require(code == 0, "search failed", output)
        require("match(es)" in output, "search did not report matches", output)

    def test_got_and_plt():
        code, output = harness.run(hello, ["break main", "c", "got", "plt"])
        require(code == 0, "got/plt failed", output)
        require("GOT entries" in output, "missing GOT header", output)
        require("printf" in output, "printf is missing from GOT/PLT", output)
        require("PLT entries" in output, "missing PLT header", output)
        require("printf@plt" in output, "printf@plt is missing", output)

    def test_checksec():
        code, output = harness.run(hello, ["checksec"])
        require(code == 0, "checksec failed", output)
        require("PIE enabled" in output, "PIE not detected", output)
        require("NX enabled" in output, "NX not detected", output)
        require("RELRO" in output, "RELRO not detected", output)

        code, output = harness.run(hello_nopie, ["checksec"])
        require(code == 0, "checksec failed on non-PIE", output)
        require("No PIE" in output, "non-PIE not detected", output)

    def test_disassembly_formats():
        code, output = harness.run(hello, ["break main", "c", "x/4i $rip"])
        require(code == 0, "x/i failed", output)

        if "disassembler unavailable" in output:
            if harness.require_disasm:
                raise AssertionError("Capstone is required but the binary has no disassembler\n"
                                     + output)
            return

        require("->" in output, "current instruction was not marked", output)
        require(
            re.search(r"0x[0-9a-f]{16}\s+<[^>]+>\s+[0-9a-f ]+\s+\w+", output) is not None,
            "disassembly column format is wrong",
            output,
        )
        require(any(mnemonic in output for mnemonic in ("lea", "mov", "push")),
                "no known mnemonic in output", output)

    def test_nearpc():
        code, output = harness.run(hello, ["break main", "c", "nearpc 5"])
        require(code == 0, "nearpc failed", output)
        if "disassembler unavailable" in output:
            if harness.require_disasm:
                raise AssertionError("Capstone is required but the binary has no disassembler\n"
                                     + output)
            return
        require("->" in output, "nearpc did not mark the current instruction", output)
        require("ret" in output or "lea" in output or "mov" in output,
                "nearpc has no instructions", output)

    def test_disassemble_symbol():
        code, output = harness.run(hello, ["disassemble main 6"])
        require(code == 0, "disassemble failed", output)
        if "disassembler unavailable" in output:
            if harness.require_disasm:
                raise AssertionError("Capstone is required but the binary has no disassembler\n"
                                     + output)
            return
        require("<main" in output, "disassemble did not symbolize main", output)
        require("push" in output or "endbr64" in output or "lea" in output,
                "disassemble has no instructions", output)

    def test_libc_symbol_lookup():
        code, output = harness.run(hello, ["break main", "c", "symbol printf"])
        require(code == 0, "symbol lookup failed", output)
        require("printf func 0x" in output, "printf was not found", output)
        require("libc.so" in output, "printf was not attributed to libc", output)

    def test_libc_breakpoint_and_backtrace():
        code, output = harness.run(
            hello, ["break main", "c", "break printf", "c", "bt"]
        )
        require(code == 0, "libc breakpoint failed", output)
        require("Set breakpoint at address 0x" in output, "libc breakpoint was not set", output)
        require("Hit breakpoint" in output, "libc breakpoint was not hit", output)
        require(
            re.search(r"frame #0: 0x[0-9a-f]+ in \w*printf", output, re.IGNORECASE) is not None,
            "libc printf frame was not symbolized",
            output,
        )
        require("__libc_start_main" in output, "libc caller was not symbolized", output)

    def test_segfault_reporting():
        code, output = harness.run(crash, ["c", "bt"])
        require(code == 0, "expected exit code 0", output)
        require("Segmentation fault at 0x0" in output, "fault address was not reported", output)
        require("frame #0" in output, "backtrace after SIGSEGV failed", output)
        require("Unknown signal" not in output, "garbage signal was reported", output)

    def test_finish():
        code, output = harness.run(nested, ["break c", "c", "finish"])
        require(code == 0, "expected exit code 0", output)
        require("return z;" in output, "finish did not return to the caller", output)

    def test_quit_command():
        code, output = harness.run(hello, ["quit", "c"])
        require(code == 0, "expected exit code 0", output)
        require("exited with code" not in output, "quit did not stop command execution", output)

    def test_batch_stdin():
        code, output = harness.run(hello, [], stdin="break main\nc\n")
        require(code == 0, "expected exit code 0", output)
        require("Hit breakpoint" in output, "stdin command was not executed", output)

    def test_unknown_command():
        code, output = harness.run(hello, ["frobnicate"])
        require(code == 1, "expected exit code 1", output)
        require("Unknown command" in output, "missing error message", output)

    def test_help_command():
        code, output = harness.run(hello, ["help"])
        require(code == 0, "expected exit code 0", output)
        require("Commands:" in output, "help text missing", output)
        for command in ("info breakpoints", "delete <id>", "condition <id>", "commands <id>",
                        "ignore <id>", "watch <addr>", "awatch <addr>"):
            require(command in output, "missing breakpoint usage: " + command, output)

    def test_missing_program():
        code, output = harness.run("/nonexistent-scdbg-target", ["c"])
        require(code == 1, "expected exit code 1", output)
        require(
            "cannot open" in output or "cannot execute" in output,
            "missing program error",
            output,
        )

    loop = harness.programs["bp_loop"]

    def test_bp_pending_libc():
        code, output = harness.run(hello, ["break printf", "info b", "c", "bt", "info b"])
        require(code == 0, "pending libc breakpoint failed", output)
        require("<pending>" in output, "unloaded symbol was not pending", output)
        require(re.search(r"frame #0: 0x[0-9a-f]+ in \w*printf", output),
                "first continue did not stop at printf", output)
        require("Resolved breakpoint 1" in output, "pending breakpoint never resolved", output)

    def test_bp_dlopen_reload():
        code, output = harness.run(harness.programs["bp_dlopen"], ["break plugin_tick",
            'commands 1 silent; printf "plugin-hit\\n"; continue', "c"],
            program_args=[harness.programs["bp_plugin.so"]])
        require(code == 0 and output.count("plugin-hit\n") == 2 and "dlopen-done" in output,
                "pending breakpoint failed across dlopen/dlclose/reload", output)

    def test_bp_watch_slots():
        program = harness.programs["bp_loop_nopie"]
        nm = subprocess.check_output(["nm", program], text=True)
        address = int(re.search(r"^([0-9a-f]+) \w watched$", nm, re.M)[1], 16)
        watch = "watch 0x%x 4" % address
        code, output = harness.run(program, [watch] * 5)
        require(code == 1 and "four hardware watchpoint slots" in output,
                "fifth watchpoint did not fail cleanly", output)
        code, output = harness.run(program, [watch, "disable 1", "enable 1", "c",
                                            "delete 1", watch, "c", "info b"])
        require(code == 0 and "Hit watchpoint 1" in output and "Hit watchpoint 2" in output,
                "watchpoint enable/disable or freed slot reuse failed", output)

    def test_bp_resolved_dlopen_reload():
        source = harness.sources["bp_dlopen"]
        line = next(i for i, text in enumerate(SOURCES["bp_dlopen"].splitlines(), 1)
                    if "auto tick" in text)
        code, output = harness.run(harness.programs["bp_dlopen"], [
            "break %s:%d" % (source, line), "c", "break plugin_tick", "delete 1",
            'commands 2 silent; printf "resolved-hit\\n"; continue', "c"],
            program_args=[harness.programs["bp_plugin.so"]])
        require(code == 0 and output.count("resolved-hit\n") == 2 and "dlopen-done" in output,
                "initially resolved breakpoint missed reload", output)

    def test_bp_multiple_module_locations():
        code, output = harness.run(harness.programs["bp_dlopen_pair"], ["break plugin_tick",
            'commands 1 silent; printf "pair-hit\\n"; continue', "c"],
            program_args=[harness.programs["bp_plugin.so"], harness.programs["bp_plugin2.so"]])
        require(code == 0 and output.count("pair-hit\n") == 2 and "pair-done" in output,
                "logical breakpoint missed second module definition", output)

    def test_bp_command_validation_atomic():
        code, output = harness.run(loop, ["break tick", 'commands 1 printf "kept\\n"',
            "commands 1 delete 1", "c"])
        require(code == 1 and "kept\n" in output and "Hit breakpoint" in output,
                "invalid command list replaced previous commands", output)

    def test_bp_disabled_memory_view():
        # A disabled site's saved byte must not overwrite a later memory write.
        program = harness.programs["bp_loop_nopie"]
        nm = subprocess.check_output(["nm", program], text=True)
        address = int(re.search(r"^([0-9a-f]+) \w tick$", nm, re.M)[1], 16)
        code, output = harness.run(program, ["break *0x%x" % address, "disable 1",
            "memory write 0x%x 0x9090909090909090" % address, "memory read 0x%x" % address])
        require(code == 0 and "0x9090909090909090" in output,
                "disabled breakpoint masked memory edits", output)

    def test_bp_watch_hidden_step():
        program = harness.programs["bp_store"]
        nm = subprocess.check_output(["nm", program], text=True)
        address = int(re.search(r"^([0-9a-f]+) \w watched$", nm, re.M)[1], 16)
        for step in ("c", "si"):
            code, output = harness.run(program, ["break store_once", "watch 0x%x 4" % address,
                "c", step, "info b", "c"])
            require(code == 0 and "Hit watchpoint 2" in output and "hits=1" in output and "store=7" in output,
                    "watchpoint lost during " + step + " over INT3", output)

    def test_bp_command_literal():
        code, output = harness.run(loop, ["break tick",
            'commands 1 silent; printf "a  b; 100%\\n"; continue', "c"])
        require(code == 0 and output.count("a  b; 100%\n") == 4,
                "inline printf changed literal whitespace or semicolon", output)

    def test_bp_memory_write_preserves_site():
        program = harness.programs["bp_store"]
        nm = subprocess.check_output(["nm", program], text=True)
        address = int(re.search(r"^([0-9a-f]+) \w store_once$", nm, re.M)[1], 16)
        # Do not resume the edited instructions: stop at the retained INT3,
        # then verify reads and deletion both expose the newly saved bytes.
        code, output = harness.run(program, ["break *0x%x" % address,
            "memory write 0x%x 0x9090909090909090" % address, "c",
            "memory read 0x%x" % address, "delete 1", "memory read 0x%x" % address])
        require(code == 0 and "Hit breakpoint" in output and output.count("0x9090909090909090") == 2,
                "memory write removed active INT3", output)

    def test_bp_watch_source_step():
        program = harness.programs["bp_line"]
        nm = subprocess.check_output(["nm", program], text=True)
        address = int(re.search(r"^([0-9a-f]+) \w watched$", nm, re.M)[1], 16)
        code, output = harness.run(program, ["break %s:3" % harness.sources["bp_line"],
            "watch 0x%x 4" % address, "c", "s", "x/1wd 0x%x" % address])
        require(code == 0 and output.count("Hit watchpoint 2") == 1 and
                re.search(r"0x[0-9a-f]+:\s+1\b", output),
                "source step resumed past first watchpoint on the same line", output)

    def test_bp_unterminated_commands():
        for commands, stdin in [([], 'break tick\ncommands 1\nsilent\n'),
                                 (["break tick", "commands 1", "silent"], None)]:
            code, output = harness.run(loop, commands, stdin=stdin)
            require(code == 1 and "unterminated" in output,
                    "unterminated command list silently accepted", output)

    def test_bp_signal_fault_instruction():
        code, output = harness.run(harness.programs["bp_fault"], ["break fault", "c", "c", "signal 11"])
        require(code == 0 and output.count("Program stopped by Segmentation fault") == 1 and
                "terminated by signal 11" in output,
                "signal delivery reexecuted faulting breakpoint instruction", output)

    def test_bp_condition_operators():
        for expression, value in [("$rdi!=1", 2), ("$rdi > 2", 3), ("$rdi>=3", 3),
                                  ("$rdi<2", 1), ("$rdi <= 2", 1)]:
            code, output = harness.run(loop, ["break tick", "condition 1 " + expression,
                                             "c", "register read rdi"])
            require(code == 0 and ("0x%x\n" % value) in output,
                    "incorrect register comparison: " + expression, output)

    def test_bp_awatch_read():
        program = harness.programs["bp_loop_nopie"]
        nm = subprocess.check_output(["nm", program], text=True)
        address = int(re.search(r"^([0-9a-f]+) \w watched$", nm, re.M)[1], 16)
        source = harness.sources["bp_loop_nopie"]
        line = next(i for i, text in enumerate(SOURCES["bp_loop"].splitlines(), 1)
                    if 'std::printf' in text)
        code, output = harness.run(program, ["break %s:%d" % (source, line), "c",
            "awatch 0x%x 4" % address, "c", "info b", "delete 2", "c"])
        require(code == 0 and "Hit watchpoint 2" in output and "done=4" in output,
                "access watchpoint did not catch read", output)

    def test_bp_management():
        code, output = harness.run(loop, ["break tick", "disable 1", "info b", "enable 1",
                                         "ignore 1 2", "c", "register read rdi", "info b",
                                         "delete 1", "c"])
        require(code == 0, "breakpoint management failed", output)
        require("0x3\n" in output, "ignore did not skip the first two calls", output)
        require(output.count("Hit breakpoint at address") == 1, "unexpected breakpoint stops", output)
        require("hits=3" in output and "done=4" in output, "hit count or deletion failed", output)

    def test_bp_disabled():
        code, output = harness.run(loop, ["break tick", "disable 1", "c"])
        require(code == 0 and "done=4" in output, "disabled breakpoint changed execution", output)
        require("Hit breakpoint" not in output, "disabled breakpoint fired", output)

    def test_bp_condition():
        code, output = harness.run(loop, ["break tick", "condition 1 $rdi == 3", "c",
                                         "register read rdi", "info b", "condition 1", "c",
                                         "register read rdi"])
        require(code == 0, "conditional breakpoint failed", output)
        require("0x3\n" in output and "0x4\n" in output and "hits=3" in output,
                "condition or clearing condition failed", output)

    def test_bp_commands():
        code, output = harness.run(loop, ["break tick",
            'commands 1 silent; printf "tick\\n"; continue', "c"])
        require(code == 0 and output.count("tick\n") == 4 and "done=4" in output,
                "automatic command list failed", output)
        require("Hit breakpoint" not in output, "silent command did not suppress hit", output)

    def test_bp_multiline_commands():
        code, output = harness.run(loop, stdin='break tick\ncommands 1\nsilent\nprintf "multi\\n"\ncontinue\nend\nc\n')
        require(code == 0 and output.count("multi\n") == 4 and "done=4" in output,
                "multiline command list failed", output)

    def test_bp_pending_disabled_deleted():
        code, output = harness.run(hello, ["break printf", "disable 1", "c"])
        require(code == 0 and "hello 3" in output and "Hit breakpoint" not in output,
                "disabled pending breakpoint fired", output)
        code, output = harness.run(hello, ["break printf", "delete 1", "info b", "c"])
        require(code == 0 and "No breakpoints" in output and "hello 3" in output,
                "pending deletion failed", output)

    def test_bp_duplicate_ids():
        code, output = harness.run(loop, ["break tick", "break tick", "info b", "delete 1", "c"])
        require(code == 0 and "done=4" in output and "Hit breakpoint" not in output,
                "duplicate breakpoint corrupted saved instruction", output)
        require("already set" in output, "duplicate was not recognized", output)

    def test_bp_invalid():
        for command in ["delete 99", "enable -1", "disable", "ignore 1 -1",
                        "condition 1 $bogus == 3", "condition 1 $rdi = 3",
                        'commands 1 delete 1', "watch 0 3", "watch 3 4"]:
            code, output = harness.run(loop, ["break tick", command])
            require(code == 1 and ("error:" in output or "usage:" in output),
                    "invalid management command accepted: " + command, output)

    def test_bp_watch_write():
        # Resolve the static address independently using nm; assert the actual
        # write changed memory and that execution can continue past the trap.
        program = harness.programs["bp_loop_nopie"]
        nm = subprocess.check_output(["nm", program], text=True)
        address = int(re.search(r"^([0-9a-f]+) \w watched$", nm, re.M)[1], 16)
        code, output = harness.run(program, ["watch 0x%x 4" % address, "c",
            "x/1wd 0x%x" % address, "info b", "delete 1", "c"])
        require(code == 0 and "Hit watchpoint 1" in output and "hits=1" in output,
                "hardware write watchpoint did not stop", output)
        require(re.search(r"0x[0-9a-f]+:\s+1\b", output) and "done=4" in output,
                "watchpoint stopped before write or failed to clean up", output)

    def test_bp_internal_shared():
        source = harness.sources["nested"]
        code, output = harness.run(nested, ["break c", "c", "break %s:7" % source,
                                           "disable 2", "finish", "info b", "c"])
        require(code == 0 and "return z;" in output, "finish lost shared disabled breakpoint", output)
        require(output.count("Hit breakpoint at address") == 1,
                "internal breakpoint was reported as a user breakpoint", output)
        require("internal" not in output, "internal breakpoint leaked into info", output)

    def dwarf5_session(program):
        code, output = harness.run(program, ["break c", "c", "next", "vars", "bt", "finish", "c"])
        require(code == 0, "DWARF5 session failed", output)
        require("y @" in output and "0xe" in output, "DWARF5 local value wrong", output)
        require(re.search(r"frame #0: 0x[0-9a-f]+ in c", output), "DWARF5 frame missing", output)
        require("return z;" in output, "DWARF5 finish source missing", output)

    def test_dwarf5_session():
        dwarf5_session(harness.programs["nested_dwarf5"])

    def test_dwarf_default_session():
        dwarf5_session(harness.programs["nested_default"])

    def test_dwarf5_nopie_session():
        dwarf5_session(harness.programs["nested_dwarf5_nopie"])

    def test_dwarf5_debuglink():
        dwarf5_session(harness.programs["nested_separate"])

    def test_dwarf5_source_break():
        program = harness.programs["nested_dwarf5"]
        source = harness.sources["nested_dwarf5"]
        code, output = harness.run(program, ["break %s:2" % source, "c", "s", "vars", "frames"])
        require(code == 0 and "y @" in output and "0xe" in output,
                "DWARF5 source breakpoint or step/frames failed", output)

    def test_dwarf5_shared_source():
        code, output = harness.run(harness.programs["bp_dlopen"], ["break plugin_tick", "c",
            "n", "vars", "n", "vars", "finish", "disable 1", "c"],
            program_args=[harness.programs["dw5_plugin.so"]])
        require(code == 0 and "value @" in output and "0x29" in output and "0x2a" in output,
                "shared-library DWARF5 source/locals/next failed", output)
        require("dlopen-done" in output, "did not finish shared-library session", output)

    def test_dwarf5_source_views():
        code, output = harness.run(harness.programs["nested_dwarf5"], ["break c", "c",
            "info sharedlibrary", "info line", "list"])
        require(code == 0 and "nested_dwarf5.cpp" in output and "libc.so" in output,
                "module/source inspection commands failed", output)
        require("int y = x * 2;" in output, "list did not show source", output)

    def test_dwarf5_values():
        code, output = harness.run(harness.programs["dw5_values"], [
            "break %s:5" % harness.sources["dw5_values"], "c", "vars"])
        require(code == 0 and re.search(r"counter @ 0x[0-9a-f]+ = 0x4d", output),
                "PIE static variable address/value wrong", output)
        require(re.search(r"p @ .*\(8 bytes\)", output), "pointer size followed pointee type", output)
        require(re.search(r"value @ 0x[0-9a-f]+ = 0x4d", output), "DWARF5 scalar read wrong", output)

    def test_dwarf5_register_frame_base():
        code, output = harness.run(harness.programs["dw5_framebase"], [
            "break %s:3" % harness.sources["dw5_framebase"], "c", "vars"])
        require(code == 0 and re.search(r"value @ 0x[0-9a-f]+ = 0x4d", output),
                "register-based frame base produced wrong local value", output)

    def test_dwarf5_recursive_frame_base():
        program = harness.programs["dw5_recursive"]
        instructions = subprocess.check_output(["objdump", "-d", program], text=True).splitlines()
        call = next(i for i, line in enumerate(instructions) if re.search(r"\bcall\b.*<_Z7recursei>", line))
        address = re.match(r"\s*([0-9a-f]+):", instructions[call + 1])[1]
        code, output = harness.run(program, ["break *0x" + address, "c", "frames"])
        values = re.findall(r"locals:.*?value @ (0x[0-9a-f]+)", output)
        require(code == 0 and len(values) >= 2 and values[0] != values[1],
                "recursive frames with identical PC reused active rbp", output)

    def cfi_names(output, gdb=False):
        pattern = (r"^#\d+\s+(?:0x[0-9a-f]+\s+in\s+)?(cfi_\w+|main)\b" if gdb else
                   r"^frame #\d+: 0x[0-9a-f]+ in (cfi_\w+|main)\b")
        return re.findall(pattern, output, re.M)

    def test_cfi_case(case):
        program, depth = cfi_programs[case]
        code, output = harness.run(program, ["break cfi_leaf", "c", "bt"])
        expected = ["cfi_leaf"] + ["cfi_level%d" % i for i in range(1, depth + 1)] + ["main"]
        require(code == 0 and cfi_names(output) == expected,
                "CFI call chain is incomplete: " + str(expected), output)
        env = os.environ.copy()
        env["DEBUGINFOD_URLS"] = ""
        reference = subprocess.run(["gdb", "-nx", "-nh", "--batch", "-ex", "set debuginfod enabled off",
            "-ex", "break cfi_leaf", "-ex", "run", "-ex", "bt", "--args", program],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30, env=env)
        require(reference.returncode == 0 and cfi_names(reference.stdout, True) == expected,
                "GDB reference call chain differs", reference.stdout)

    def test_cfi_finish():
        program, _ = cfi_programs[3]
        code, output = harness.run(program, ["break cfi_leaf", "c", "finish", "bt"])
        require(code == 0 and cfi_names(output)[0:1] == ["cfi_level1"],
                "optimized finish failed to reach physical caller", output)

    def test_cfi_next():
        program, _ = cfi_programs[3]
        code, output = harness.run(program, ["break cfi_level1", "c", "n", "bt"])
        require(code == 0 and cfi_names(output)[0:1] == ["cfi_level1"],
                "optimized next entered callee or lost caller", output)

    def test_cfi_variables():
        code, output = harness.run(harness.programs["cfi_values"], [
            "break %s:3" % harness.sources["cfi_values"], "c", "vars", "frames"])
        require(code == 0 and re.search(r"local @ 0x[0-9a-f]+ = 0x1234", output),
                "frameless local address did not use CFI CFA", output)

    def test_cfi_inline():
        code, output = harness.run(harness.programs["cfi_inline"], ["break cfi_sink", "c", "bt"])
        require(code == 0 and "inline_inner" in output and "inline_outer" in output and "[inline]" in output,
                "optimized inline chain missing", output)

    def test_cfi_cache_register_write():
        program, _ = cfi_programs[3]
        code, output = harness.run(
            program,
            [
                "break cfi_leaf",
                "c",
                "bt",
                "register write rsp 0",
                "register write rbp 0",
                "register read rsp",
                "bt",
            ],
        )
        require(code == 0 and "0x0\n" in output, "register write failed", output)
        after = output.split("0x0\n", 1)[1]
        require("cfi_level1" not in after, "register write reused stale frame cache", output)

    def test_cfi_signal_frame():
        code, output = harness.run(harness.programs["cfi_signal"], ["break cfi_signal_stop", "c",
            "signal 10", "bt", "finish", "bt"])
        require(code == 0 and "cfi_signal_handler" in output and "main" in cfi_names(output),
                "CFI did not unwind through signal trampoline", output)

    def test_cfi_missing_fallback():
        program = harness.programs["cfi_nocfi"]
        symbols = subprocess.check_output(["nm", program], text=True)
        address = int(re.search(r"^([0-9a-f]+) \w cfi_leaf$", symbols, re.M)[1], 16) + 4
        code, output = harness.run(program, ["break *0x%x" % address, "c", "bt", "frames"])
        require(code == 0 and cfi_names(output)[:4] == ["cfi_leaf", "cfi_level1", "cfi_level2", "main"],
                "validated frame-pointer fallback lost callers", output)

    def test_cfi_missing_entry():
        program = harness.programs["cfi_nocfi"]
        symbols = subprocess.check_output(["nm", program], text=True)
        address = int(re.search(r"^([0-9a-f]+) \w cfi_leaf$", symbols, re.M)[1], 16)
        code, output = harness.run(program, ["break *0x%x" % address, "c", "bt", "finish", "bt"])
        require(code == 0 and cfi_names(output)[:5] == ["cfi_leaf", "cfi_level1", "cfi_level2", "main", "cfi_level1"],
                "no-CFI function entry inherited rbp skipped immediate caller", output)

    def test_cfi_entry_prologue():
        program, depth = cfi_programs[2]
        symbols = subprocess.check_output(["nm", program], text=True)
        address = int(re.search(r"^([0-9a-f]+) \w cfi_leaf$", symbols, re.M)[1], 16)
        code, output = harness.run(program, ["break *0x%x" % address, "c", "bt", "finish", "bt"])
        names = cfi_names(output)
        require(code == 0 and names[:depth + 2] == ["cfi_leaf", "cfi_level1", "cfi_level2", "main"]
                and names[depth + 2:depth + 3] == ["cfi_level1"],
                "CFI could not unwind/finish at unexecuted prologue", output)

    def test_cfi_finish_recursive():
        code, output = harness.run(harness.programs["cfi_recursive"], ["break cfi_recurse", "ignore 1 1",
            "c", "delete 1", "finish", "bt"])
        require(code == 0 and cfi_names(output) == ["cfi_recurse", "main"],
                "finish stopped at a deeper recursive return sharing the same address", output)

    def test_cfi_stripped():
        code, output = harness.run(harness.programs["cfi_stripped"], [
            "break *0x%x" % stripped_leaf, "c", "bt"])
        frames = re.findall(r"^frame #\d+: 0x[0-9a-f]+", output, re.M)
        require(code == 0 and len(frames) >= 4, "stripped ELF .eh_frame lost physical callers", output)

    def test_cfi_next_inferior_trap():
        code, output = harness.run(harness.programs["cfi_trap"], ["break cfi_trap_outer", "c", "n", "bt"])
        require(code == 0 and cfi_names(output)[:1] == ["cfi_trap_deeper"],
                "next resumed past an inferior SIGTRAP", output)

    def test_cfi_next_user_breakpoint():
        code, output = harness.run(cfi_programs[3][0], ["break cfi_level1", "c", "break cfi_leaf", "n", "bt"])
        require(code == 0 and cfi_names(output)[:1] == ["cfi_leaf"],
                "next ignored a user breakpoint in deeper frame", output)

    def test_cfi_finish_user_breakpoint():
        code, output = harness.run(harness.programs["cfi_recursive"], ["break cfi_recurse", "ignore 1 1",
            "c", "condition 1 $rdi == 1", "finish", "bt", "info b"])
        require(code == 0 and cfi_names(output)[:3] == ["cfi_recurse", "cfi_recurse", "cfi_recurse"]
                and "hits=3" in output, "finish ignored or recounted deeper user breakpoint", output)

    def test_expr_structs():
        source = harness.sources["types"]
        line = next(i for i, text in enumerate(SOURCES["types"].splitlines(), 1)
                    if "return x +" in text)
        code, output = harness.run(harness.programs["types"], [
            "break %s:%d" % (source, line), "c", "vars",
            "p x", "p/x x", "p arr", "p arr[1]", "p *arr", "p arr+1", "p *(arr+1)",
            "x/1wx &x", "x/1gx arr",
            "p n1", "p n1.val",
            "p n1.next->val", "p *n1.next", "p &x", "p/s msg", "p global",
            "ptype n1", "ptype struct node",
            "set x = 99", "p x", "set arr[1] = 77", "p arr[1]", "p arr",
            "set n1.next->val = 9", "p n1.next->val", "p *n1.next",
            "set global = 5", "p global", "p $rsp"])
        require(code == 0, "expression session failed", output)
        require(re.search(r"(?m)^42$", output), "p x failed", output)
        require("0x2a" in output, "p/x failed", output)
        require("{10, 20, 30, 40}" in output, "array printing failed", output)
        require(re.search(r"(?m)^20$", output), "array index failed", output)
        require(re.search(r"(?m)^10$", output), "array decay failed", output)
        require("0x0000002a" in output, "x expression address failed", output)
        require("0x000000140000000a" in output, "x aggregate address failed", output)
        require(re.search(r"n1 @ 0x[0-9a-f]+ = \{val = 1, next = 0x[0-9a-f]+\}", output) is not None,
                "aggregate variables printing failed", output)
        require(re.search(r"\{val = 1, next = 0x[0-9a-f]+\}", output) is not None,
                "struct printing failed", output)
        require("2" in output and "hello" in output and "123" in output,
                "pointer/string/global expression failed", output)
        require("struct node {" in output and "int val;" in output and
                "struct node * next;" in output, "ptype failed", output)
        require(re.search(r"(?m)^99$", output) and "{10, 77, 30, 40}" in output,
                "set scalar/array failed", output)
        require("{val = 9, next = 0x" in output, "set member failed", output)
        require(re.search(r"(?m)^5$", output), "set global failed", output)
        require(re.search(r"(?m)^0x[0-9a-f]+$", output), "p register failed", output)

    def test_expr_condition():
        source = harness.sources["types"]
        line = next(i for i, text in enumerate(SOURCES["types"].splitlines(), 1)
                    if "return x +" in text)
        code, output = harness.run(harness.programs["types"], [
            "break %s:%d" % (source, line),
            "condition 1 n1.val == 1", "c", "p n1.val",
            "condition 1 n1.val == 2", "c"])
        require(code == 0, "conditional breakpoint session failed", output)
        require(output.count("Hit breakpoint") == 1,
                "conditional breakpoint hit count wrong", output)
        require("Process" in output and "exited" in output,
                "false condition did not resume to exit", output)
        require(re.search(r"(?m)^1$", output), "condition body did not run", output)

    def test_expr_multidim_array():
        source = harness.sources["types_ext"]
        line = next(i for i, text in enumerate(SOURCES["types_ext"].splitlines(), 1)
                    if "return mat[1][2]" in text)
        code, output = harness.run(harness.programs["types_ext"], [
            "break %s:%d" % (source, line), "c",
            "ptype mat", "ptype mat[0]", "ptype mat[0][0]",
            "p mat", "p mat[1]", "p mat[1][2]", "p (*(mat + 1))[0]",
            "set mat[1][2] = 99", "p mat[1][2]", "p mat"])
        require(code == 0, "multidim array session failed", output)
        require("int [2][3]" in output and "int [3]" in output, "multidim ptype failed", output)
        require("{{1, 2, 3}, {4, 5, 6}}" in output, "2D array print failed", output)
        require("{4, 5, 6}" in output, "subarray print failed", output)
        require(re.search(r"(?m)^6$", output) and re.search(r"(?m)^4$", output),
                "2D array indexing/decay failed", output)
        require(re.search(r"(?m)^99$", output) and "{{1, 2, 3}, {4, 5, 99}}" in output,
                "2D array assignment failed", output)

    def test_expr_bitfield_anon():
        line = next(i for i, text in enumerate(SOURCES["types_ext"].splitlines(), 1)
                    if "return mat[1][2]" in text)
        for prog_name in ("types_ext", "types_ext_dw3"):
            source = harness.sources[prog_name]
            code, output = harness.run(harness.programs[prog_name], [
                "break %s:%d" % (source, line), "c",
                "ptype f", "p f", "p f.a", "p f.b", "p f.c",
                "set f.b = 19", "set f.c = -5", "p f",
                "ptype pkt", "p pkt", "p pkt.kind", "p/x pkt.lo", "p/x pkt.hi", "p/x pkt.raw",
                "set pkt.hi = 0xabcd", "p/x pkt.raw"])
            require(code == 0, "bitfield/anon session failed (%s)" % prog_name, output)
            require("unsigned int a : 3;" in output and "unsigned int b : 6;" in output and
                    "int c : 5;" in output, "bitfield ptype failed (%s)" % prog_name, output)
            require("{a = 5, b = 42, c = -3}" in output,
                    "bitfield struct print failed (%s)" % prog_name, output)
            require("{a = 5, b = 19, c = -5}" in output,
                    "bitfield write failed or clobbered neighbor (%s)" % prog_name, output)
            require("union {" in output and "struct {" in output and
                    re.search(r"(?:short unsigned int|unsigned short) lo;", output) is not None,
                    "anonymous aggregate ptype failed (%s)" % prog_name, output)
            require("0x3456" in output and "0x1234" in output and "0x12343456" in output,
                    "anonymous member read failed (%s)" % prog_name, output)
            require("0xabcd3456" in output,
                    "anonymous member write failed (%s)" % prog_name, output)
        code, output = harness.run(harness.programs["types_ext"], [
            "break %s:%d" % (harness.sources["types_ext"], line), "c", "p &f.b"])
        require("error: cannot take the address of a bitfield" in output,
                "address of bitfield should fail", output)

    def test_expr_inline_locals():
        code, output = harness.run(harness.programs["inline_vars"], [
            "break inline_sink", "c", "finish",
            "bt", "vars", "p inner_local", "p outer_local"])
        require(code == 0, "inline locals session failed", output)
        require("[inline] inline_leaf" in output, "inline frame missing after finish", output)
        require("inner_local" in output and "outer_local" in output,
                "vars missing inline or outer local", output)
        require(re.search(r"(?m)^37$", output), "p inner_local failed", output)
        require(re.search(r"(?m)^103$", output), "p outer_local failed", output)

    def test_phase6_help_and_settings():
        code, output = harness.run(harness.programs["types"], [
            "help", "help bt", "help ctx",
            "show", "set context on", "set context-sections regs stack",
            "set color on", "set prompt status", "show"])
        require(code == 0, "phase6 help/settings failed", output)
        require("Commands:" in output and "Use 'help <command>' for details." in output,
                "help header missing", output)
        require("backtrace -" in output and "Usage: backtrace" in output, "help bt failed", output)
        require("context -" in output and "Aliases: ctx" in output, "help ctx failed", output)
        require("context: off" in output and "context: on" in output, "context toggle failed", output)
        require("context-sections: regs stack" in output, "context-sections update failed", output)
        require("color: on" in output and "prompt: status" in output, "color/prompt update failed", output)

        code, output = harness.run(harness.programs["types"], ["help does_not_exist"])
        require(code == 1 and "unknown command" in output, "unknown help topic should fail", output)

    def test_phase6_context_on_stop():
        source = harness.sources["types"]
        line = next(i for i, text in enumerate(SOURCES["types"].splitlines(), 1)
                    if "return x +" in text)
        code, output = harness.run(harness.programs["types"], [
            "set context on",
            "break %s:%d" % (source, line), "c",
            "set color on", "ctx regs"])
        require(code == 0, "phase6 context session failed", output)
        for banner in ("[ REGISTERS ]", "[ DISASM ]", "[ SOURCE ]", "[ STACK ]", "[ BACKTRACE ]"):
            require(banner in output, "auto context missing %s" % banner, output)
        require("\033[1;36m[ REGISTERS ]\033[0m" in output, "color context banner missing", output)

    def test_phase6_logging_and_source():
        source = harness.sources["types"]
        line = next(i for i, text in enumerate(SOURCES["types"].splitlines(), 1)
                    if "return x +" in text)
        log_path = os.path.join(harness.workdir, "phase6.log")
        script_path = os.path.join(harness.workdir, "phase6.scdbg")
        with open(script_path, "w", encoding="utf-8") as handle:
            handle.write("# test script\n")
            handle.write("break %s:%d\n" % (source, line))
            handle.write("c\n")
            handle.write("p x\n")
        code, output = harness.run(harness.programs["types"], [
            "set logging file %s" % log_path,
            "set logging on",
            "source %s" % script_path,
            "set logging off"])
        require(code == 0, "phase6 logging/source session failed", output)
        require(os.path.isfile(log_path), "log file was not created", output)
        with open(log_path, "r", encoding="utf-8") as handle:
            logged = handle.read()
        require("Hit breakpoint" in logged and re.search(r"(?m)^42$", logged) is not None,
                "log file missing mirrored output:\n" + logged, output)

    def test_phase7_heap_tcache_bins_vis_errno():
        source = harness.sources["heap_demo"]
        line = next(i for i, text in enumerate(SOURCES["heap_demo"].splitlines(), 1)
                    if "return guard[0]" in text)
        code, output = harness.run(harness.programs["heap_demo"], [
            "break %s:%d" % (source, line), "c",
            "heap", "tcache", "bins", "vis 8", "errno"])
        require(code == 0, "phase7 heap/errno session failed", output)
        require("Heap: 0x" in output and "tcache_perthread_struct" in output and
                "Top chunk" in output, "heap command output incomplete", output)
        require("Free chunk (tcache 0x30)" in output and "Free chunk (bin)" in output,
                "heap chunk classification failed", output)
        require(re.search(r"0x30 \[2\]: 0x[0-9a-f]+ —▸ 0x[0-9a-f]+ ◂— 0x0", output) is not None,
                "tcache safe-linked chain failed", output)
        require("tcachebins" in output and "unsortedbin / smallbins / largebins" in output and
                "<main_arena>" in output, "bins command output incomplete", output)
        require("HELLO_HEAP" in output and "<-- Top chunk" in output,
                "vis command output incomplete", output)
        require(re.search(r"errno = 13 \(Permission denied\) @ 0x[0-9a-f]+", output) is not None,
                "errno command failed", output)

    def test_phase6_pwndbg_ui():
        source = harness.sources["heap_demo"]
        line = next(i for i, text in enumerate(SOURCES["heap_demo"].splitlines(), 1)
                    if "return guard[0]" in text)
        code, output = harness.run(harness.programs["heap_demo"], [
            "set color on",
            "set context-sections regs disasm stack",
            "set context on",
            "break %s:%d" % (source, line), "c",
            "stepi",
            "set context-clear on", "ctx regs",
            "vmmap"])
        require(code == 0, "pwndbg UI session failed", output)
        require("─" in output and "EFLAGS" in output and "[ " in output,
                "Unicode banner or EFLAGS decode missing", output)
        require("*RIP" in output, "register diff highlight after stepi missing", output)
        require("\033[2J\033[H" in output, "context-clear escape sequence missing", output)
        require("\033[1;32m►" in output and "\033[31m" in output and "\033[35m" in output,
                "semantic color codes missing in disasm/vmmap", output)

    tests = [("cfi_gdb_case_%02d" % case, lambda case=case: test_cfi_case(case)) for case in range(20)] + [
        ("cfi_finish_optimized", test_cfi_finish),
        ("cfi_next_optimized", test_cfi_next),
        ("cfi_variables_omit_frame_pointer", test_cfi_variables),
        ("cfi_inline_chain", test_cfi_inline),
        ("cfi_cache_register_write", test_cfi_cache_register_write),
        ("cfi_signal_frame", test_cfi_signal_frame),
        ("cfi_missing_fallback", test_cfi_missing_fallback),
        ("cfi_missing_entry", test_cfi_missing_entry),
        ("cfi_entry_prologue", test_cfi_entry_prologue),
        ("cfi_finish_recursive", test_cfi_finish_recursive),
        ("cfi_stripped", test_cfi_stripped),
        ("cfi_next_inferior_trap", test_cfi_next_inferior_trap),
        ("cfi_next_user_breakpoint", test_cfi_next_user_breakpoint),
        ("cfi_finish_user_breakpoint", test_cfi_finish_user_breakpoint),
        ("expr_structs", test_expr_structs),
        ("expr_condition", test_expr_condition),
        ("expr_multidim_array", test_expr_multidim_array),
        ("expr_bitfield_anon", test_expr_bitfield_anon),
        ("expr_inline_locals", test_expr_inline_locals),
        ("phase6_help_and_settings", test_phase6_help_and_settings),
        ("phase6_context_on_stop", test_phase6_context_on_stop),
        ("phase6_logging_and_source", test_phase6_logging_and_source),
        ("phase7_heap_tcache_bins_vis_errno", test_phase7_heap_tcache_bins_vis_errno),
        ("phase6_pwndbg_ui", test_phase6_pwndbg_ui),
        ("dwarf5_session", test_dwarf5_session),
        ("dwarf_default_session", test_dwarf_default_session),
        ("dwarf5_nopie_session", test_dwarf5_nopie_session),
        ("dwarf5_debuglink", test_dwarf5_debuglink),
        ("dwarf5_source_break", test_dwarf5_source_break),
        ("dwarf5_shared_source", test_dwarf5_shared_source),
        ("dwarf5_source_views", test_dwarf5_source_views),
        ("dwarf5_values", test_dwarf5_values),
        ("dwarf5_register_frame_base", test_dwarf5_register_frame_base),
        ("dwarf5_recursive_frame_base", test_dwarf5_recursive_frame_base),
        ("bp_signal_fault_instruction", test_bp_signal_fault_instruction),
        ("bp_watch_source_step", test_bp_watch_source_step),
        ("bp_unterminated_commands", test_bp_unterminated_commands),
        ("bp_condition_operators", test_bp_condition_operators),
        ("bp_awatch_read", test_bp_awatch_read),
        ("bp_watch_hidden_step", test_bp_watch_hidden_step),
        ("bp_command_literal", test_bp_command_literal),
        ("bp_memory_write_preserves_site", test_bp_memory_write_preserves_site),
        ("bp_resolved_dlopen_reload", test_bp_resolved_dlopen_reload),
        ("bp_multiple_module_locations", test_bp_multiple_module_locations),
        ("bp_dlopen_reload", test_bp_dlopen_reload),
        ("bp_watch_slots", test_bp_watch_slots),
        ("bp_command_validation_atomic", test_bp_command_validation_atomic),
        ("bp_disabled_memory_view", test_bp_disabled_memory_view),
        ("bp_pending_libc", test_bp_pending_libc),
        ("bp_management", test_bp_management),
        ("bp_disabled", test_bp_disabled),
        ("bp_condition", test_bp_condition),
        ("bp_commands", test_bp_commands),
        ("bp_multiline_commands", test_bp_multiline_commands),
        ("bp_pending_disabled_deleted", test_bp_pending_disabled_deleted),
        ("bp_duplicate_ids", test_bp_duplicate_ids),
        ("bp_invalid", test_bp_invalid),
        ("bp_watch_write", test_bp_watch_write),
        ("bp_internal_shared", test_bp_internal_shared),
        ("help", test_help),
        ("version", test_version),
        ("no_program", test_no_program),
        ("basic_break", test_basic_break),
        ("empty_input", test_empty_input_does_not_crash),
        ("duplicate_breakpoint", test_duplicate_breakpoint),
        ("invalid_line_number", test_invalid_line_number),
        ("unknown_register", test_unknown_register),
        ("invalid_memory_read", test_invalid_memory_read),
        ("invalid_breakpoint_address", test_invalid_breakpoint_address),
        ("exit_handling", test_exit_handling),
        ("dwarf5_graceful", test_dwarf5_graceful),
        ("non_pie_base", test_non_pie_base),
        ("no_debug_symbols", test_no_debug_symbols),
        ("backtrace_alias", test_backtrace_alias),
        ("variables_alias", test_variables_alias),
        ("source_line_breakpoint", test_source_line_breakpoint),
        ("source_line_suffix", test_source_line_suffix),
        ("decimal_address_breakpoint", test_decimal_address_breakpoint),
        ("star_address_breakpoint", test_star_address_breakpoint),
        ("target_arguments", test_target_arguments),
        ("attach_detach", test_attach_detach),
        ("signal_delivery", test_signal_delivery),
        ("examine_memory", test_examine_memory),
        ("examine_string", test_examine_string),
        ("search_memory", test_search_memory),
        ("got_and_plt", test_got_and_plt),
        ("checksec", test_checksec),
        ("disassembly_formats", test_disassembly_formats),
        ("nearpc", test_nearpc),
        ("disassemble_symbol", test_disassemble_symbol),
        ("libc_symbol_lookup", test_libc_symbol_lookup),
        ("libc_breakpoint_and_backtrace", test_libc_breakpoint_and_backtrace),
        ("segfault_reporting", test_segfault_reporting),
        ("finish", test_finish),
        ("quit_command", test_quit_command),
        ("batch_stdin", test_batch_stdin),
        ("unknown_command", test_unknown_command),
        ("help_command", test_help_command),
        ("missing_program", test_missing_program),
    ]

    failures = 0
    ran = 0
    for name, test in tests:
        if args.filter and args.filter not in name:
            continue
        ran += 1
        try:
            test()
            print("[PASS] %s" % name)
        except AssertionError as error:
            failures += 1
            print("[FAIL] %s: %s" % (name, error))
        except Exception as error:  # noqa: BLE001 - report unexpected failures
            failures += 1
            print("[FAIL] %s: unexpected error: %s" % (name, error))

    print("\n%d test(s) run, %d failure(s)" % (ran, failures))
    if not args.keep:
        shutil.rmtree(workdir, ignore_errors=True)
    else:
        print("fixtures kept in %s" % workdir)

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
