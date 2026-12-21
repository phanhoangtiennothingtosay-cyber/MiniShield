#include <minishield/minishield.hpp>

#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <string>
#include <stdexcept>
#include <chrono>
#include <thread>
#include <vector>

inline void check(bool condition, const char* expression, int line) {
    if (!condition) {
        std::cerr << "CHECK failed at line " << line << ": "
                  << expression << '\n';
        std::exit(EXIT_FAILURE);
    }
}

#define CHECK(condition) check((condition), #condition, __LINE__)

static std::string read_file(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    CHECK(static_cast<bool>(input));
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

static std::uint64_t count_occurrences(const std::string& text, const std::string& needle) {
    std::uint64_t count = 0;
    std::size_t position = 0;
    while ((position = text.find(needle, position)) != std::string::npos) {
        ++count;
        position += needle.size();
    }
    return count;
}

int main() {
    using namespace minishield;

    RateLimitConfig rate_config;
    rate_config.capacity = 3.0;
    rate_config.refill_per_second = 0.01;
    rate_config.max_clients = 16;

    RateLimiter limiter(rate_config);
    CHECK(limiter.allow("client-A"));
    CHECK(limiter.allow("client-A"));
    CHECK(limiter.allow("client-A"));
    CHECK(!limiter.allow("client-A"));
    CHECK(limiter.allow("client-B"));

    RequestGuard guard;
    RequestMetadata request;
    request.payload_size = 1024;
    request.header_count = 10;
    request.target_length = 100;
    CHECK(guard.inspect(request) == GuardResult::Accepted);

    request.payload_size = 2U * 1024U * 1024U;
    CHECK(guard.inspect(request) == GuardResult::PayloadTooLarge);

    Shield invalid_config_shield;
    invalid_config_shield.max_clients(0);
    CHECK(!invalid_config_shield.protect());
    CHECK(!invalid_config_shield.allow("client-invalid-config"));
    invalid_config_shield.max_clients(32);
    CHECK(invalid_config_shield.protect());
    CHECK(invalid_config_shield.allow("client-recovered"));

    bool invalid_limiter_rejected = false;
    try {
        RateLimitConfig invalid_rate;
        invalid_rate.max_clients = hard_max_tracked_clients + 1;
        RateLimiter should_throw(invalid_rate);
    } catch (const std::invalid_argument&) {
        invalid_limiter_rejected = true;
    }
    CHECK(invalid_limiter_rejected);

    bool invalid_bucket_rejected = false;
    try {
        TokenBucket invalid_bucket(
            std::numeric_limits<double>::infinity(), 1.0);
    } catch (const std::invalid_argument&) {
        invalid_bucket_rejected = true;
    }
    CHECK(invalid_bucket_rejected);

    RateLimitConfig single_client_config;
    single_client_config.max_clients = 1;
    single_client_config.idle_timeout = std::chrono::hours(1);
    RateLimiter single_client(single_client_config);
    CHECK(single_client.check("known") == RateLimitResult::Accepted);
    CHECK(single_client.check("new-client") == RateLimitResult::ClientCapacityReached);

    IpTimeline lru_timeline(2, 1, 3);
    CHECK(lru_timeline.record("alpha", 1, false, false));
    CHECK(!lru_timeline.record("beta", 1, true, false));
    CHECK(!lru_timeline.record("gamma", 2, true, false));
    CHECK(lru_timeline.record("alpha", 3, false, false));

    IpTimeline monotonic_timeline(2, 2, 3);
    CHECK(!monotonic_timeline.record("clock-client", 10, false, false));
    CHECK(monotonic_timeline.record("clock-client", 1, false, false));

    bool invalid_guard_rejected = false;
    try {
        GuardConfig invalid_guard;
        invalid_guard.max_payload_size = hard_max_payload_size + 1;
        RequestGuard should_throw(invalid_guard);
    } catch (const std::invalid_argument&) {
        invalid_guard_rejected = true;
    }
    CHECK(invalid_guard_rejected);

    Shield shield;
    shield.rate_limit(30.0, 10.0)
          .max_clients(128)
          .max_payload(1024U * 1024U)
          .max_headers(64)
          .max_target(8192);
    CHECK(shield.protect());

    RequestMetadata valid_request;
    valid_request.payload_size = 512;
    valid_request.header_count = 8;
    valid_request.target_length = 128;
    CHECK(shield.admit("client-C", valid_request));

    valid_request.payload_size = 2U * 1024U * 1024U;
    CHECK(!shield.admit("client-C", valid_request));

    const auto stats = limiter.statistics();
    CHECK(stats.accepted == 4);
    CHECK(stats.rejected == 1);

    // Concurrent callers share one limiter safely.
    RateLimitConfig concurrent_config;
    concurrent_config.capacity = 1000.0;
    concurrent_config.refill_per_second = 1.0;
    RateLimiter concurrent_limiter(concurrent_config);

    std::vector<std::thread> workers;
    for (int i = 0; i < 4; ++i) {
        workers.emplace_back([&concurrent_limiter, i] {
            const std::string key = "worker-" + std::to_string(i);
            for (int n = 0; n < 100; ++n) {
                (void)concurrent_limiter.allow(key);
            }
        });
    }
    for (auto& worker : workers) {
        worker.join();
    }

    CHECK(concurrent_limiter.statistics().accepted == 400);

    // Hybrid logging: event records, per-second IP summary and suspicion marker.
    const std::string log_path = "minishield-test.log";
    std::filesystem::remove(log_path);
    Shield logged;
    logged.rate_limit(1.0, 0.001)
          .max_clients(16)
          .log_to(log_path, 1024U * 1024U)
          .suspicion_threshold(3, 5);
    CHECK(logged.protect());

    RequestMetadata log_request;
    CHECK(logged.admit("198.51.100.7", log_request));
    for (int i = 0; i < 4; ++i) {
        CHECK(!logged.admit("198.51.100.7", log_request));
    }
    logged.flush_logs();

    std::ifstream log_input(log_path);
    CHECK(static_cast<bool>(log_input));
    std::string log_text((std::istreambuf_iterator<char>(log_input)),
                         std::istreambuf_iterator<char>());
    CHECK(log_text.find("REQUEST_ACCEPTED") != std::string::npos);
    CHECK(log_text.find("RATE_LIMITED") != std::string::npos);
    CHECK(log_text.find("SUSPICIOUS_ACTIVITY") != std::string::npos);
    CHECK(log_text.find("IP_SECOND") != std::string::npos);
    CHECK(log_text.find("198.51.100.7") != std::string::npos);
    log_input.close();
    std::filesystem::remove(log_path);


    // Invalid client keys must be logged as INVALID_REQUEST, not RATE_LIMITED.
    const std::string invalid_log_path = "minishield-invalid-test.log";
    std::filesystem::remove(invalid_log_path);
    {
        Shield invalid_logged;
        invalid_logged.log_to(invalid_log_path);
        CHECK(invalid_logged.protect());
        CHECK(!invalid_logged.allow(""));
        invalid_logged.flush_logs();
        CHECK(invalid_logged.statistics().invalid == 1);
        CHECK(invalid_logged.logging_status().write_failures == 0);
    }
    const std::string invalid_log = read_file(invalid_log_path);
    CHECK(invalid_log.find("INVALID_REQUEST") != std::string::npos);
    CHECK(invalid_log.find("RATE_LIMITED") == std::string::npos);
    std::filesystem::remove(invalid_log_path);

    // Control bytes in untrusted client keys are rendered as printable escapes.
    const std::string escaped_log_path = "minishield-escaped-key-test.log";
    std::filesystem::remove(escaped_log_path);
    {
        Shield escaped;
        escaped.log_to(escaped_log_path);
        CHECK(escaped.protect());
        const std::string hostile_key{"bad\t\x1B\n", 6};
        CHECK(escaped.allow(hostile_key));
        escaped.flush_logs();
    }
    const std::string escaped_log = read_file(escaped_log_path);
    CHECK(escaped_log.find("bad\\x09\\x1B\\x0A") != std::string::npos);
    std::filesystem::remove(escaped_log_path);

    // A full client table records a global capacity event without creating
    // per-key timeline entries for unbounded unknown-key churn.
    const std::string capacity_log_path = "minishield-capacity-test.log";
    std::filesystem::remove(capacity_log_path);
    {
        Shield capacity_guard;
        capacity_guard.max_clients(1).log_to(capacity_log_path);
        CHECK(capacity_guard.protect());
        CHECK(capacity_guard.allow("first-client"));
        for (int i = 0; i < 20; ++i) {
            CHECK(!capacity_guard.allow("attacker-" + std::to_string(i)));
        }
        capacity_guard.flush_logs();
    }
    const std::string capacity_log = read_file(capacity_log_path);
    CHECK(capacity_log.find("CLIENT_CAPACITY_REACHED") != std::string::npos);
    CHECK(capacity_log.find("attacker-") == std::string::npos);
    std::filesystem::remove(capacity_log_path);

    // Direct active-log symlinks are rejected rather than followed.
    const std::string symlink_target = "minishield-symlink-target.log";
    const std::string symlink_path = "minishield-symlink-log.log";
    std::filesystem::remove(symlink_target);
    std::filesystem::remove(symlink_path);
    {
        std::ofstream target(symlink_target, std::ios::binary);
        target << "protected";
    }
    std::error_code symlink_ec;
    std::filesystem::create_symlink(symlink_target, symlink_path, symlink_ec);
    if (!symlink_ec) {
        LogWriter symlink_writer(symlink_path);
        CHECK(!symlink_writer.write_line("must-not-follow"));
        CHECK(read_file(symlink_target) == "protected");
        std::filesystem::remove(symlink_path);
    }
    std::filesystem::remove(symlink_target);

    // Concurrent request logging and flush_logs() must preserve events and timeline totals.
    const std::string concurrent_log_path = "minishield-concurrent-test.log";
    std::filesystem::remove(concurrent_log_path);
    {
        Shield concurrent_logged;
        concurrent_logged.rate_limit(1000.0, 0.01).max_clients(32)
                          .log_to(concurrent_log_path);
        CHECK(concurrent_logged.protect());

        std::atomic<bool> finished{false};
        std::thread flusher([&] {
            while (!finished.load(std::memory_order_relaxed)) {
                concurrent_logged.flush_logs();
                std::this_thread::yield();
            }
        });

        std::vector<std::thread> request_workers;
        for (int i = 0; i < 4; ++i) {
            request_workers.emplace_back([&concurrent_logged, i] {
                const std::string key = "concurrent-" + std::to_string(i);
                RequestMetadata metadata;
                for (int n = 0; n < 200; ++n) {
                    CHECK(concurrent_logged.admit(key, metadata));
                }
            });
        }
        for (auto& worker : request_workers) worker.join();
        finished.store(true, std::memory_order_relaxed);
        flusher.join();
        concurrent_logged.flush_logs();

        CHECK(concurrent_logged.statistics().accepted == 800);
        CHECK(concurrent_logged.logging_status().write_failures == 0);
    }
    const std::string concurrent_log = read_file(concurrent_log_path);
    CHECK(count_occurrences(concurrent_log, "\tREQUEST_ACCEPTED") == 800);
    std::uint64_t timeline_requests = 0;
    std::size_t line_start = 0;
    while (line_start < concurrent_log.size()) {
        const auto line_end = concurrent_log.find('\n', line_start);
        const auto line = concurrent_log.substr(
            line_start, line_end == std::string::npos
                ? std::string::npos : line_end - line_start);
        const auto marker = line.find("\trequests=");
        if (marker != std::string::npos) {
            timeline_requests += std::stoull(line.substr(marker + 10));
        }
        if (line_end == std::string::npos) break;
        line_start = line_end + 1;
    }
    CHECK(timeline_requests == 800);
    std::filesystem::remove(concurrent_log_path);

    // Different Shield instances targeting the same path share one path mutex.
    const std::string shared_log_path = "minishield-shared-path-test.log";
    std::filesystem::remove(shared_log_path);
    {
        Shield first;
        Shield second;
        first.rate_limit(500.0, 0.01).log_to(shared_log_path);
        second.rate_limit(500.0, 0.01).log_to(shared_log_path);
        CHECK(first.protect());
        CHECK(second.protect());

        std::thread a([&] {
            for (int i = 0; i < 100; ++i) CHECK(first.allow("first-client"));
        });
        std::thread b([&] {
            for (int i = 0; i < 100; ++i) CHECK(second.allow("second-client"));
        });
        a.join();
        b.join();
        first.flush_logs();
        second.flush_logs();
        CHECK(first.logging_status().write_failures == 0);
        CHECK(second.logging_status().write_failures == 0);
    }
    const std::string shared_log = read_file(shared_log_path);
    CHECK(count_occurrences(shared_log, "\tREQUEST_ACCEPTED") == 200);
    std::filesystem::remove(shared_log_path);

    // Independent LogWriter instances on one path serialize append and rotation.
    const std::string rotating_path = "minishield-rotation-test.log";
    std::filesystem::remove(rotating_path);
    std::filesystem::remove(rotating_path + ".1");
    {
        LogWriter first(rotating_path, 128);
        LogWriter second(rotating_path, 128);
        std::thread a([&] {
            for (int i = 0; i < 100; ++i) CHECK(first.write_line("writer-A-0123456789"));
        });
        std::thread b([&] {
            for (int i = 0; i < 100; ++i) CHECK(second.write_line("writer-B-0123456789"));
        });
        a.join();
        b.join();
        CHECK(first.status().lines_written + second.status().lines_written == 200);
        CHECK(first.status().write_failures == 0);
        CHECK(second.status().write_failures == 0);
        CHECK(first.status().rotation_failures == 0);
        CHECK(second.status().rotation_failures == 0);
    }
    CHECK(std::filesystem::file_size(rotating_path) <= 128);
    CHECK(std::filesystem::file_size(rotating_path + ".1") <= 128);
    std::filesystem::remove(rotating_path);
    std::filesystem::remove(rotating_path + ".1");

    // Writers sharing a path must use the strictest configured size cap.
    const std::string mixed_limit_path = "minishield-mixed-limit-test.log";
    std::filesystem::remove(mixed_limit_path);
    std::filesystem::remove(mixed_limit_path + ".1");
    {
        LogWriter strict_writer(mixed_limit_path, 128);
        LogWriter permissive_writer(mixed_limit_path, 256);
        std::thread a([&] {
            for (int i = 0; i < 80; ++i) CHECK(strict_writer.write_line("strict-writer-0123456789"));
        });
        std::thread b([&] {
            for (int i = 0; i < 80; ++i) CHECK(permissive_writer.write_line("permissive-writer-0123456789"));
        });
        a.join();
        b.join();
        CHECK(strict_writer.status().write_failures == 0);
        CHECK(permissive_writer.status().write_failures == 0);
    }
    CHECK(std::filesystem::file_size(mixed_limit_path) <= 128);
    CHECK(std::filesystem::file_size(mixed_limit_path + ".1") <= 128);
    std::filesystem::remove(mixed_limit_path);
    std::filesystem::remove(mixed_limit_path + ".1");

    // Rotation errors must be visible and must not append past the size cap.
    const std::string failed_rotation_path = "minishield-failed-rotation.log";
    std::filesystem::remove_all(failed_rotation_path);
    std::filesystem::remove_all(failed_rotation_path + ".1");
    {
        std::ofstream active(failed_rotation_path, std::ios::binary);
        active << "123456789012345";
    }
    std::filesystem::create_directories(failed_rotation_path + ".1");
    {
        std::ofstream sentinel(failed_rotation_path + ".1/keep.txt");
        sentinel << "keep";
    }
    {
        LogWriter writer(failed_rotation_path, 16);
        CHECK(!writer.write_line("x"));
        CHECK(writer.status().write_failures == 1);
        CHECK(writer.status().rotation_failures == 1);
    }
    CHECK(std::filesystem::file_size(failed_rotation_path) == 15);
    std::filesystem::remove_all(failed_rotation_path);
    std::filesystem::remove_all(failed_rotation_path + ".1");

    // Missing parent directories are exposed as write failures.
    const std::string missing_dir_log = "minishield-missing-parent/log.txt";
    std::filesystem::remove_all("minishield-missing-parent");
    {
        LogWriter writer(missing_dir_log);
        CHECK(!writer.write_line("cannot-open"));
        CHECK(writer.status().write_failures == 1);
        CHECK(writer.status().lines_written == 0);
    }

    std::cout << "MiniShield v0.2.1: all tests passed\n";
    return 0;
}
