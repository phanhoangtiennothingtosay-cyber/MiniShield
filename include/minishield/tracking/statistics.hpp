#pragma once

#include "minishield/core/types.hpp"

#include <atomic>
#include <cstdint>

namespace minishield {

class Statistics {
public:
    void record_accepted() noexcept {
        accepted_.fetch_add(1, std::memory_order_relaxed);
    }

    void record_rejected() noexcept {
        rejected_.fetch_add(1, std::memory_order_relaxed);
    }

    void record_invalid() noexcept {
        invalid_.fetch_add(1, std::memory_order_relaxed);
    }

    void record_evicted() noexcept {
        evicted_.fetch_add(1, std::memory_order_relaxed);
    }

    [[nodiscard]] StatisticsSnapshot snapshot() const noexcept {
        return {
            accepted_.load(std::memory_order_relaxed),
            rejected_.load(std::memory_order_relaxed),
            invalid_.load(std::memory_order_relaxed),
            evicted_.load(std::memory_order_relaxed)
        };
    }

private:
    std::atomic<std::uint64_t> accepted_{0};
    std::atomic<std::uint64_t> rejected_{0};
    std::atomic<std::uint64_t> invalid_{0};
    std::atomic<std::uint64_t> evicted_{0};
};

} // namespace minishield
