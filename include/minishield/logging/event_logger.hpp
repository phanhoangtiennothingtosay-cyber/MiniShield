#pragma once

#include "minishield/logging/log_writer.hpp"
#include "minishield/tracking/ip_timeline.hpp"

#include <chrono>
#include <ctime>
#include <iomanip>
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
        const auto now = std::chrono::system_clock::now();
        const auto seconds = std::chrono::time_point_cast<std::chrono::seconds>(now);
        const auto epoch = seconds.time_since_epoch().count();
        const std::string stamp = timestamp(seconds);
        const std::string key = sanitize(client_key);

        std::lock_guard<std::mutex> lock(mutex_);
        write_timeline(timeline_.take_completed(epoch));
        const bool accepted = event == LogEvent::RequestAccepted;
        const bool invalid = event == LogEvent::InvalidRequest;
        const bool newly_suspicious = timeline_.record(
            key, static_cast<std::int64_t>(epoch), accepted, invalid);

        writer_.write_line(stamp + "\tEVENT\t" + key + "\t" + event_name(event));
        if (newly_suspicious) {
            writer_.write_line(stamp + "\tEVENT\t" + key + "\tSUSPICIOUS_ACTIVITY");
        }
    }

    void flush() {
        std::lock_guard<std::mutex> lock(mutex_);
        write_timeline(timeline_.flush());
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
        for (unsigned char ch : value.substr(0, 128)) {
            if (ch == '\t' || ch == '\n' || ch == '\r') result.push_back('_');
            else result.push_back(static_cast<char>(ch));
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
            writer_.write_line(timestamp(std::chrono::system_clock::time_point{\n                std::chrono::seconds{row.second}}) + "\tIP_SECOND\t" +
                row.client_key + "\trequests=" + std::to_string(row.requests) +
                "\taccepted=" + std::to_string(row.accepted) +
                "\trejected=" + std::to_string(row.rejected) +
                "\tinvalid=" + std::to_string(row.invalid));
        }
    }

    LogWriter writer_;
    IpTimeline timeline_;
    std::mutex mutex_;
};

} // namespace minishield
