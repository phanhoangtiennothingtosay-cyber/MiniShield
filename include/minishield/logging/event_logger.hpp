#pragma once

#include "minishield/logging/log_writer.hpp"
#include "minishield/tracking/ip_timeline.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <iomanip>
#include <limits>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace minishield {

enum class LogEvent {
    RequestAccepted,
    RateLimited,
    InvalidRequest,
    SuspiciousActivity
};

class EventLogger {
public:
    EventLogger(std::string path, std::size_t max_bytes,
                std::size_t max_clients, std::uint64_t suspicion_count,
                std::uint64_t suspicion_window_seconds)
        : writer_(std::move(path), max_bytes),
          timeline_(max_clients, suspicion_count, suspicion_window_seconds) {}

    void record(std::string_view client_key, LogEvent event) {
        // Timestamp acquisition shares the timeline lock, so a delayed thread
        // cannot insert an older pre-lock timestamp after a newer event.
        std::lock_guard<std::mutex> lock(mutex_);
        const auto wall_seconds = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        const auto epoch = std::max<std::int64_t>(wall_seconds, last_epoch_second_);
        last_epoch_second_ = epoch;
        const auto event_time = std::chrono::system_clock::time_point{
            std::chrono::seconds{epoch}};
        const std::string stamp = timestamp(event_time);
        const std::string key = sanitize(client_key);

        write_timeline(timeline_.take_completed(epoch));
        const bool accepted = event == LogEvent::RequestAccepted;
        const bool invalid = event == LogEvent::InvalidRequest;
        const bool newly_suspicious = timeline_.record(key, epoch, accepted, invalid);

        (void)writer_.write_line(
            stamp + "\tEVENT\t" + key + "\t" + event_name(event));
        if (newly_suspicious) {
            (void)writer_.write_line(
                stamp + "\tEVENT\t" + key + "\tSUSPICIOUS_ACTIVITY");
        }
    }

    void flush() {
        std::lock_guard<std::mutex> lock(mutex_);
        write_timeline(timeline_.flush());
    }

    [[nodiscard]] LoggingStatus status() const noexcept {
        return writer_.status();
    }

private:
    template <typename TimePoint>
    static std::string timestamp(TimePoint point) {
        const std::time_t value = std::chrono::system_clock::to_time_t(point);
        std::tm tm_value{};
#if defined(_WIN32)
        gmtime_s(&tm_value, &value);
#else
        gmtime_r(&value, &tm_value);
#endif
        std::ostringstream out;
        out << std::put_time(&tm_value, "%Y-%m-%dT%H:%M:%SZ");
        return out.str();
    }

    static std::string sanitize(std::string_view value) {
        std::string result;
        result.reserve(value.size() < 128 ? value.size() : 128);
        for (char raw : value.substr(0, 128)) {
            const auto ch = static_cast<unsigned char>(raw);
            if (ch == '\t' || ch == '\n' || ch == '\r') result.push_back('_');
            else result.push_back(raw);
        }
        return result;
    }

    static const char* event_name(LogEvent event) {
        switch (event) {
            case LogEvent::RequestAccepted: return "REQUEST_ACCEPTED";
            case LogEvent::RateLimited: return "RATE_LIMITED";
            case LogEvent::InvalidRequest: return "INVALID_REQUEST";
            case LogEvent::SuspiciousActivity: return "SUSPICIOUS_ACTIVITY";
        }
        return "UNKNOWN";
    }

    void write_timeline(const std::vector<IpSecondSnapshot>& rows) {
        for (const auto& row : rows) {
            // LogWriter keeps failed-write diagnostics in its status counters.
            (void)writer_.write_line(
                timestamp(std::chrono::system_clock::time_point{
                    std::chrono::seconds{row.second}}) + "\tIP_SECOND\t" +
                row.client_key + "\trequests=" + std::to_string(row.requests) +
                "\taccepted=" + std::to_string(row.accepted) +
                "\trejected=" + std::to_string(row.rejected) +
                "\tinvalid=" + std::to_string(row.invalid));
        }
    }

    LogWriter writer_;
    IpTimeline timeline_;
    mutable std::mutex mutex_;
    std::int64_t last_epoch_second_ = std::numeric_limits<std::int64_t>::min();
};

} // namespace minishield
