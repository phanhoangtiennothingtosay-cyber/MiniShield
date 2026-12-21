#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>

namespace minishield {

inline constexpr std::size_t hard_max_tracked_clients = 16384;
inline constexpr std::size_t hard_max_client_key_length = 1024;
inline constexpr std::uint64_t hard_max_suspicion_window_seconds = 60;
inline constexpr double hard_max_rate_value = 1000000.0;
inline constexpr std::size_t hard_max_payload_size = 16U * 1024U * 1024U;
inline constexpr std::size_t hard_max_header_count = 1024;
inline constexpr std::size_t hard_max_target_length = 64U * 1024U;

struct RateLimitConfig {
    double capacity = 20.0;
    double refill_per_second = 5.0;
    std::size_t max_clients = 4096;
    std::size_t max_key_length = 128;
    std::chrono::seconds idle_timeout{120};
};

struct GuardConfig {
    std::size_t max_payload_size = 1U * 1024U * 1024U;
    std::size_t max_header_count = 64;
    std::size_t max_target_length = 8192;
};

struct ShieldConfig {
    RateLimitConfig rate_limit{};
    GuardConfig request_guard{};
};

} // namespace minishield
