#include "breakpoint.hpp"

#include "target.hpp"
#include "utils.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <iomanip>
#include <set>
#include <sstream>
#include <stdexcept>

namespace scdbg {

    namespace {
        std::string addr_string(std::uintptr_t addr) {
            std::ostringstream os;
            os << "0x" << std::hex << addr;
            return os.str();
        }
    } // namespace

    void bp_location::enable() {
        if (m_enabled) {
            return;
        }
        if (m_target == nullptr) {
            throw std::runtime_error("breakpoint has no target");
        }

        std::uint64_t data = 0;
        if (!m_target->read_word(m_addr, data)) {
            throw std::runtime_error("cannot read memory at " + addr_string(m_addr));
        }
        m_saved_data = static_cast<std::uint8_t>(data & 0xff);
        const std::uint64_t patched = (data & ~0xffULL) | 0xccULL;

        if (!m_target->write_word(m_addr, patched)) {
            throw std::runtime_error("cannot write breakpoint at " + addr_string(m_addr));
        }

        m_enabled = true;
    }

    void bp_location::disable() {
        if (!m_enabled) {
            return;
        }
        if (m_target == nullptr) {
            return;
        }

        std::uint64_t data = 0;
        if (!m_target->read_word(m_addr, data)) {
            throw std::runtime_error("cannot read memory at " + addr_string(m_addr));
        }
        const std::uint64_t restored = (data & ~0xffULL) | m_saved_data;

        if (!m_target->write_word(m_addr, restored)) {
            throw std::runtime_error("cannot restore instruction at " + addr_string(m_addr));
        }

        m_enabled = false;
    }

    int breakpoint_manager::create(std::vector<std::uintptr_t> addresses, const std::string &name,
                                   bool internal) {
        std::sort(addresses.begin(), addresses.end());
        addresses.erase(std::unique(addresses.begin(), addresses.end()), addresses.end());
        if (!internal) {
            for (const auto &entry : m_breakpoints) {
                const auto &bp = entry.second;
                if (!bp.internal && bp.type == breakpoint::kind::software &&
                    ((!name.empty() && name == bp.name) ||
                     (!addresses.empty() && addresses == bp.locations))) {
                    return bp.id;
                }
            }
        }
        breakpoint bp;
        bp.id = internal ? m_next_internal-- : m_next_id++;
        bp.internal = internal;
        bp.name = name;
        bp.locations = std::move(addresses);
        m_breakpoints.emplace(bp.id, bp);
        try {
            sync();
        } catch (...) {
            m_breakpoints.erase(bp.id);
            sync();
            throw;
        }
        return bp.id;
    }

    breakpoint &breakpoint_manager::get(int id) {
        auto it = m_breakpoints.find(id);
        if (it == m_breakpoints.end())
            throw std::runtime_error("no breakpoint numbered " + std::to_string(id));
        return it->second;
    }

    void breakpoint_manager::set_target(target *t) {
        m_sites.clear();
        m_target = t;
        if (m_target && m_target->alive())
            sync();
    }

    void breakpoint_manager::detach_locations_for_restart() {
        m_sites.clear();
        for (auto it = m_breakpoints.begin(); it != m_breakpoints.end();) {
            auto &bp = it->second;
            if (bp.internal || bp.type != breakpoint::kind::software) {
                it = m_breakpoints.erase(it);
                continue;
            }
            if (!bp.name.empty()) {
                bp.locations.clear();
            }
            ++it;
        }
        m_target = nullptr;
    }

    void breakpoint_manager::sync() {
        if (!m_target || !m_target->alive()) {
            m_sites.clear();
            return;
        }
        std::set<std::uintptr_t> wanted;
        for (const auto &entry : m_breakpoints) {
            const auto &bp = entry.second;
            if (bp.enabled && bp.type == breakpoint::kind::software)
                wanted.insert(bp.locations.begin(), bp.locations.end());
        }
        for (auto it = m_sites.begin(); it != m_sites.end();) {
            if (!wanted.count(it->first)) {
                if (m_target->alive())
                    it->second.disable();
                it = m_sites.erase(it);
            } else
                ++it;
        }
        for (auto addr : wanted) {
            auto result = m_sites.emplace(addr, bp_location{*m_target, addr});
            result.first->second.enable();
        }
    }

    void breakpoint_manager::bind(int id, std::vector<std::uintptr_t> addresses) {
        auto previous = get(id).locations;
        get(id).locations = std::move(addresses);
        try {
            sync();
        } catch (...) {
            get(id).locations = std::move(previous);
            sync();
            throw;
        }
    }

    void breakpoint_manager::erase(int id) {
        auto bp = get(id);
        if (bp.watch_slot >= 0 && bp.enabled && m_target && m_target->alive() &&
            !m_target->clear_watchpoint(bp.watch_slot))
            throw std::runtime_error("failed to clear hardware watchpoint");
        get(id).enabled = false;
        try {
            sync();
        } catch (...) {
            get(id).enabled = bp.enabled;
            throw;
        }
        m_breakpoints.erase(id);
    }

    void breakpoint_manager::set_enabled(int id, bool enabled) {
        auto &bp = get(id);
        if (bp.enabled == enabled)
            return;
        if (bp.watch_slot >= 0) {
            if (!m_target || !m_target->alive())
                throw std::runtime_error("the program is not being run");
            const bool ok =
                enabled ? m_target->set_watchpoint(bp.watch_slot, bp.locations[0], bp.watch_size,
                                                   bp.type == breakpoint::kind::watch_access)
                        : m_target->clear_watchpoint(bp.watch_slot);
            if (!ok)
                throw std::runtime_error("failed to update hardware watchpoint");
        }
        bp.enabled = enabled;
        try {
            sync();
        } catch (...) {
            bp.enabled = !enabled;
            sync();
            throw;
        }
    }

    void breakpoint_manager::clear() {
        while (!m_breakpoints.empty())
            erase(m_breakpoints.begin()->first);
    }

    bool breakpoint_manager::inserted(std::uintptr_t addr) const {
        auto it = m_sites.find(addr);
        return it != m_sites.end() && it->second.is_enabled();
    }

    void breakpoint_manager::suspend(std::uintptr_t addr) {
        auto it = m_sites.find(addr);
        if (it != m_sites.end())
            it->second.disable();
    }

    void breakpoint_manager::restore(std::uintptr_t addr) {
        auto it = m_sites.find(addr);
        if (it != m_sites.end())
            it->second.enable();
    }

    std::vector<int> breakpoint_manager::hits(std::uintptr_t addr, unsigned watch_mask) {
        std::vector<int> result;
        for (auto &entry : m_breakpoints) {
            auto &bp = entry.second;
            if (!bp.enabled)
                continue;
            const bool hit = bp.type == breakpoint::kind::software
                                 ? watch_mask == 0 &&
                                       std::find(bp.locations.begin(), bp.locations.end(), addr) !=
                                           bp.locations.end()
                                 : (watch_mask & (1U << bp.watch_slot)) != 0;
            if (hit) {
                ++bp.hit_count;
                result.push_back(bp.id);
            }
        }
        return result;
    }

    bool breakpoint_manager::accepts(int id) {
        auto &bp = get(id);
        if (bp.ignore_count) {
            --bp.ignore_count;
            return false;
        }
        return true;
    }

    void breakpoint_manager::set_condition(int id, const std::string &expression) {
        if (expression.empty()) {
            get(id).condition.clear();
            return;
        }
        int parens = 0, brackets = 0;
        for (std::size_t i = 0; i < expression.size(); ++i) {
            const char c = expression[i];
            if (c == '$') {
                const std::size_t start = ++i;
                while (i < expression.size() &&
                       (std::isalnum(static_cast<unsigned char>(expression[i])) ||
                        expression[i] == '_'))
                    ++i;
                const std::string name = expression.substr(start, i - start);
                reg r;
                if (name.empty() || !find_register(name, r))
                    throw std::runtime_error("unknown register '$" + name + "'");
                --i;
            } else if (c == '(') {
                ++parens;
            } else if (c == ')') {
                if (--parens < 0)
                    throw std::runtime_error("unbalanced ')' in condition");
            } else if (c == '[') {
                ++brackets;
            } else if (c == ']') {
                if (--brackets < 0)
                    throw std::runtime_error("unbalanced ']' in condition");
            } else if (c == '=') {
                const bool part_of_compare =
                    (i + 1 < expression.size() && expression[i + 1] == '=') ||
                    (i > 0 && (expression[i - 1] == '=' || expression[i - 1] == '!' ||
                               expression[i - 1] == '<' || expression[i - 1] == '>'));
                if (!part_of_compare)
                    throw std::runtime_error("condition uses '='; use '=='");
            }
        }
        if (parens != 0 || brackets != 0)
            throw std::runtime_error("unbalanced brackets in condition");
        std::size_t last = expression.find_last_not_of(" \t");
        if (last != std::string::npos && std::strchr("+-*/&|<>=!.", expression[last]))
            throw std::runtime_error("condition ends with an operator");
        get(id).condition = expression;
    }

    void breakpoint_manager::set_commands(int id, const std::vector<std::string> &commands) {
        auto &bp = get(id);
        bool continued = false;
        for (const auto &line : commands) {
            if (continued)
                throw std::runtime_error("continue must be the last breakpoint command");
            if (line == "continue" || line == "c")
                continued = true;
            else if (line == "silent")
                continue;
            else if (line.size() >= 9 && line.compare(0, 8, "printf \"") == 0 &&
                     line.back() == '"') {
                // Literal strings only: never pass user input to a C format string.
                continue;
            } else
                throw std::runtime_error(
                    "breakpoint commands support silent, printf \"text\", continue");
        }
        bp.commands = commands;
    }

    int breakpoint_manager::watch(std::uintptr_t addr, unsigned size, bool access) {
        if (!addr || (size != 1 && size != 2 && size != 4 && size != 8) || addr % size)
            throw std::runtime_error(
                "watch address must be nonzero and aligned; size must be 1, 2, 4 or 8");
        bool occupied[4] = {};
        for (const auto &entry : m_breakpoints)
            if (entry.second.watch_slot >= 0)
                occupied[entry.second.watch_slot] = true;
        int slot = 0;
        while (slot < 4 && occupied[slot])
            ++slot;
        if (slot == 4)
            throw std::runtime_error("all four hardware watchpoint slots are in use");
        if (!m_target || !m_target->alive())
            throw std::runtime_error("the program is not being run");
        if (!m_target->set_watchpoint(slot, addr, size, access))
            throw std::runtime_error("failed to install hardware watchpoint");
        breakpoint bp;
        bp.id = m_next_id++;
        bp.type = access ? breakpoint::kind::watch_access : breakpoint::kind::watch_write;
        bp.locations = {addr};
        bp.watch_slot = slot;
        bp.watch_size = size;
        m_breakpoints.emplace(bp.id, bp);
        return bp.id;
    }

    void breakpoint_manager::print_info(std::ostream &out) const {
        bool any = false;
        for (const auto &entry : m_breakpoints) {
            const auto &bp = entry.second;
            if (bp.internal)
                continue;
            if (!any)
                out << "Num Type Enabled Address What\n";
            any = true;
            out << bp.id << ' '
                << (bp.type == breakpoint::kind::software ? "breakpoint" : "watchpoint") << ' '
                << (bp.enabled ? "yes" : "no");
            if (bp.locations.empty())
                out << " <pending>";
            for (auto addr : bp.locations)
                out << " 0x" << std::hex << addr << std::dec;
            out << ' ' << bp.name << " hits=" << bp.hit_count << " ignore=" << bp.ignore_count;
            if (!bp.condition.empty())
                out << " condition=" << bp.condition;
            out << '\n';
            for (const auto &line : bp.commands)
                out << "    " << line << '\n';
        }
        if (!any)
            out << "No breakpoints.\n";
    }

    void breakpoint_manager::overlay(std::uintptr_t addr, void *buffer, std::size_t size) const {
        auto *bytes = static_cast<std::uint8_t *>(buffer);
        for (const auto &entry : m_sites)
            if (entry.second.is_enabled() && entry.first >= addr && entry.first - addr < size)
                bytes[entry.first - addr] = entry.second.saved_byte();
    }

    void breakpoint_manager::discard_unmapped() {
        if (!m_target || !m_target->alive()) {
            m_sites.clear();
            return;
        }
        const auto regions = m_target->regions();
        if (regions.empty())
            throw std::runtime_error("cannot read target memory mappings");
        const auto mapped = [&regions](std::uintptr_t addr) {
            for (const auto &region : regions)
                if (addr >= region.start && addr < region.end)
                    return true;
            return false;
        };
        // dlclose already removed these bytes: never restore an old instruction
        // into an unmapped address (or keep its saved byte for a future dlopen).
        for (auto it = m_sites.begin(); it != m_sites.end();)
            if (!mapped(it->first))
                it = m_sites.erase(it);
            else
                ++it;
        for (auto &entry : m_breakpoints) {
            auto &bp = entry.second;
            if (bp.type != breakpoint::kind::software)
                continue;
            auto &locations = bp.locations;
            locations.erase(
                std::remove_if(locations.begin(), locations.end(),
                               [&mapped](std::uintptr_t addr) { return !mapped(addr); }),
                locations.end());
        }
    }

    void breakpoint_manager::write_word(std::uintptr_t addr, std::uint64_t value) {
        auto patched = value;
        auto *bytes = reinterpret_cast<std::uint8_t *>(&patched);
        for (const auto &site : m_sites)
            if (site.second.is_enabled() && site.first >= addr && site.first - addr < sizeof(value))
                bytes[site.first - addr] = 0xcc;
        if (!m_target || !m_target->write_word(addr, patched))
            throw std::runtime_error("cannot write memory at " + addr_string(addr));
        const auto *original = reinterpret_cast<const std::uint8_t *>(&value);
        for (auto &site : m_sites)
            if (site.second.is_enabled() && site.first >= addr && site.first - addr < sizeof(value))
                site.second.m_saved_data = original[site.first - addr];
    }

} // namespace scdbg
