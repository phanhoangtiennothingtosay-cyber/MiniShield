#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>

namespace minishield {

using Clock = std::chrono::steady_clock;

struct RequestMetadata {
    std::size_t payload_size = 0;
    std::size_t header_count = 0;
    std::size_t target_length = 0;
};

enum class GuardResult {
    Accepted,
    PayloadTooLarge,
    TooManyHeaders,
    TargetTooLarge
};

enum class RateLimitResult {
    Accepted,
    RateLimited,
    ClientCapacityReached,
    Invalid
};

struct StatisticsSnapshot {
    std::uint64_t accepted = 0;
    std::uint64_t rejected = 0;
    std::uint64_t invalid = 0;
    std::uint64_t evicted = 0;
};

struct LoggingStatus {
    std::uint64_t lines_written = 0;
    std::uint64_t write_failures = 0;
    std::uint64_t rotation_failures = 0;
};

} // namespace minishield
