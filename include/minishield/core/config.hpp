#pragma once

#include <chrono>
#include <cstddef>

namespace minishield {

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
