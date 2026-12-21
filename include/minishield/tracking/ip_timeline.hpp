#pragma once

#include "minishield/core/config.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <list>
#include <stdexcept>
#include <iterator>
#include <string>
#include <utility>
#include <unordered_map>
#include <vector>

namespace minishield {

struct IpSecondSnapshot {
    std::string client_key;
    std::int64_t second = 0;
    std::uint64_t requests = 0;
    std::uint64_t accepted = 0;
    std::uint64_t rejected = 0;
    std::uint64_t invalid = 0;
};

class IpTimeline {
public:
    explicit IpTimeline(std::size_t max_clients = 4096,
                        std::uint64_t suspicion_count = 10,
                        std::uint64_t suspicion_window_seconds = 5)
        : max_clients_(max_clients),
          suspicion_count_(suspicion_count),
          suspicion_window_(suspicion_window_seconds ? suspicion_window_seconds : 1) {
        if (max_clients_ == 0 || max_clients_ > hard_max_tracked_clients ||
            suspicion_window_ > hard_max_suspicion_window_seconds) {
            throw std::invalid_argument("MiniShield timeline configuration exceeds hard limits");
        }
    }

    // Returns true only when this event crosses the suspicion threshold.
    // LRU eviction is O(1), preventing unique-key churn from forcing a full scan.
    bool record(const std::string& key, std::int64_t second, bool accepted,
                bool invalid) {
        auto it = entries_.find(key);
        if (it == entries_.end()) {
            if (entries_.size() >= max_clients_) {
                entries_.erase(lru_.front());
                lru_.pop_front();
            }
            lru_.push_back(key);
            const auto position = std::prev(lru_.end());
            try {
                it = entries_.emplace(key, Entry{}).first;
            } catch (...) {
                lru_.erase(position);
                throw;
            }
            it->second.lru_position = position;
        } else {
            lru_.splice(lru_.end(), lru_, it->second.lru_position);
            it->second.lru_position = std::prev(lru_.end());
        }

        Entry& entry = it->second;
        // The timeline is monotonic even when a caller supplies a wall-clock
        // timestamp that moves backwards. This also bounds rejection buckets
        // to at most one entry per second in the fixed suspicion window.
        if (entry.has_last_second && second < entry.last_second) {
            second = entry.last_second;
        }
        entry.last_second = second;
        entry.has_last_second = true;
        if (entry.current.second != second) {
            entry.current = IpSecondSnapshot{};
            entry.current.client_key = key;
            entry.current.second = second;
        }

        ++entry.current.requests;
        if (invalid) ++entry.current.invalid;
        else if (accepted) ++entry.current.accepted;
        else ++entry.current.rejected;

        while (!entry.rejections.empty() &&
               second >= entry.rejections.front().first &&
               static_cast<std::uint64_t>(second) -
                   static_cast<std::uint64_t>(entry.rejections.front().first) >=
                   suspicion_window_) {
            entry.rejection_total -= entry.rejections.front().second;
            entry.rejections.pop_front();
        }

        if (!accepted && !invalid) {
            if (!entry.rejections.empty() && entry.rejections.back().first == second) {
                ++entry.rejections.back().second;
            } else {
                entry.rejections.emplace_back(second, 1U);
            }
            ++entry.rejection_total;
        }

        const bool now_suspicious = suspicion_count_ > 0 &&
            entry.rejection_total >= suspicion_count_;
        const bool newly_suspicious = now_suspicious && !entry.suspicious;
        entry.suspicious = now_suspicious;
        return newly_suspicious;
    }

    std::vector<IpSecondSnapshot> take_completed(std::int64_t current_second) {
        std::vector<IpSecondSnapshot> result;
        for (auto& pair : entries_) {
            Entry& entry = pair.second;
            if (entry.current.requests && entry.current.second < current_second) {
                result.push_back(entry.current);
                entry.current = IpSecondSnapshot{};
            }
        }
        return result;
    }

    std::vector<IpSecondSnapshot> flush() {
        std::vector<IpSecondSnapshot> result;
        for (auto& pair : entries_) {
            Entry& entry = pair.second;
            if (entry.current.requests) result.push_back(entry.current);
            entry.current = IpSecondSnapshot{};
        }
        return result;
    }

private:
    struct Entry {
        IpSecondSnapshot current{};
        std::deque<std::pair<std::int64_t, std::uint64_t>> rejections;
        std::uint64_t rejection_total = 0;
        std::int64_t last_second = 0;
        bool has_last_second = false;
        bool suspicious = false;
        std::list<std::string>::iterator lru_position;
    };

    std::size_t max_clients_;
    std::uint64_t suspicion_count_;
    std::uint64_t suspicion_window_;
    std::list<std::string> lru_;
    std::unordered_map<std::string, Entry> entries_;
};

} // namespace minishield
