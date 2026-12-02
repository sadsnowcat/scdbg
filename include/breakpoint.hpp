#ifndef SCDBG_BREAKPOINT_HPP
#define SCDBG_BREAKPOINT_HPP

#include "registers.hpp"
#include <cstdint>
#include <map>
#include <ostream>
#include <string>
#include <vector>

namespace scdbg {
    class target;

    class bp_location {
    public:
        bp_location(target &t, std::uintptr_t addr) : m_target{&t}, m_addr{addr} {}

        // 失败时抛 std::runtime_error（例如地址不可读 / 不可写）。
        void enable();
        void disable();

        bool is_enabled() const { return m_enabled; }
        std::uint8_t saved_byte() const { return m_saved_data; }
        std::uintptr_t get_address() const { return m_addr; }

    private:
        friend class breakpoint_manager;
        target *m_target{nullptr};
        std::uintptr_t m_addr{0};
        bool m_enabled{false};
        std::uint8_t m_saved_data{0};
    };

    struct breakpoint {
        enum class kind { software, watch_write, watch_access };
        int id{0};
        kind type{kind::software};
        bool enabled{true}, internal{false};
        std::string name;
        std::vector<std::uintptr_t> locations;
        std::uint64_t hit_count{0}, ignore_count{0};
        std::string condition;
        std::vector<std::string> commands;
        int watch_slot{-1};
        unsigned watch_size{1};
    };

    class breakpoint_manager {
    public:
        explicit breakpoint_manager(target *t = nullptr) : m_target{t} {}
        void set_target(target *t);
        void detach_locations_for_restart();
        int create(std::vector<std::uintptr_t> addresses, const std::string &name = "",
                   bool internal = false);
        int watch(std::uintptr_t addr, unsigned size, bool access);
        breakpoint &get(int id);
        const std::map<int, breakpoint> &all() const { return m_breakpoints; }
        const std::map<std::uintptr_t, bp_location> &sites() const { return m_sites; }
        void bind(int id, std::vector<std::uintptr_t> addresses);
        void erase(int id);
        void set_enabled(int id, bool enabled);
        void clear();
        bool inserted(std::uintptr_t addr) const;
        void suspend(std::uintptr_t addr);
        void restore(std::uintptr_t addr);
        std::vector<int> hits(std::uintptr_t addr, unsigned watch_mask = 0);
        bool accepts(int id);
        void set_condition(int id, const std::string &expression);
        void set_commands(int id, const std::vector<std::string> &commands);
        void print_info(std::ostream &out) const;
        void overlay(std::uintptr_t addr, void *buffer, std::size_t size) const;
        void discard_unmapped();
        void write_word(std::uintptr_t addr, std::uint64_t value);

    private:
        void sync();
        target *m_target{nullptr};
        int m_next_id{1}, m_next_internal{-1};
        std::map<int, breakpoint> m_breakpoints;
        std::map<std::uintptr_t, bp_location> m_sites;
    };
} // namespace scdbg

#endif
