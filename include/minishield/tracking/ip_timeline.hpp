#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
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
        : max_clients_(max_clients ? max_clients : 1),
          suspicion_count_(suspicion_count),
          suspicion_window_(suspicion_window_seconds ? suspicion_window_seconds : 1) {}

    // Returns true only when this event crosses the suspicion threshold.
    bool record(const std::string& key, std::int64_t second, bool accepted,
                bool invalid) {
        auto it = entries_.find(key);
        if (it == entries_.end()) {
            if (entries_.size() >= max_clients_) {
                auto oldest = entries_.begin();
                for (auto candidate = entries_.begin(); candidate != entries_.end(); ++candidate) {
                    if (candidate->second.last_second < oldest->second.last_second)
                        oldest = candidate;
                }
                entries_.erase(oldest);
            }
            it = entries_.emplace(key, Entry{}).first;
        }

        Entry& entry = it->second;
        entry.last_second = second;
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
               second - entry.rejections.front().first >=
                   static_cast<std::int64_t>(suspicion_window_)) {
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
        bool suspicious = false;
    };

    std::size_t max_clients_;
    std::uint64_t suspicion_count_;
    std::uint64_t suspicion_window_;
    std::unordered_map<std::string, Entry> entries_;
};

} // namespace minishield
