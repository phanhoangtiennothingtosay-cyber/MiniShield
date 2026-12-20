#pragma once

#include "minishield/core/types.hpp"

#include <atomic>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <utility>

namespace minishield {

// Synchronous writer. Same normalized paths share a process-local lock.
// Independent processes and distinct symlink/hard-link aliases are not coordinated.
class LogWriter {
private:
    struct PathMutexRegistry {
        std::mutex mutex;
        std::unordered_map<std::string, std::weak_ptr<std::mutex>> locks;
    };

    static std::shared_ptr<std::mutex> acquire_path_mutex(const std::string& key) {
        static PathMutexRegistry registry;
        std::lock_guard<std::mutex> lock(registry.mutex);
        auto it = registry.locks.find(key);
        if (it != registry.locks.end()) {
            if (auto existing = it->second.lock()) return existing;
        }

        auto created = std::make_shared<std::mutex>();
        registry.locks[key] = created;

        // Bound registry growth when applications create many temporary paths.
        if (registry.locks.size() > 128) {
            for (auto current = registry.locks.begin();
                 current != registry.locks.end();) {
                if (current->second.expired()) current = registry.locks.erase(current);
                else ++current;
            }
        }
        return created;
    }

    static std::string normalize_path(std::string path) {
        if (path.empty()) return {};
        std::error_code ec;
        const auto absolute = std::filesystem::absolute(path, ec);
        if (!ec) return absolute.lexically_normal().string();
        return std::filesystem::path(path).lexically_normal().string();
    }

public:
    explicit LogWriter(std::string path = "minishield.log",
                       std::size_t max_bytes = 8U * 1024U * 1024U)
        : path_(normalize_path(std::move(path))), max_bytes_(max_bytes) {
        if (!path_.empty()) path_mutex_ = acquire_path_mutex(path_);
    }

    LogWriter(const LogWriter&) = delete;
    LogWriter& operator=(const LogWriter&) = delete;
    LogWriter(LogWriter&&) = delete;
    LogWriter& operator=(LogWriter&&) = delete;

    [[nodiscard]] bool write_line(std::string_view line) {
        if (path_.empty() || max_bytes_ == 0 || !path_mutex_) {
            record_write_failure();
            return false;
        }

        // Serialize size inspection, rotation, append, and flush across all
        // writers that resolve to the same normalized path.
        std::lock_guard<std::mutex> lock(*path_mutex_);

        if (line.size() >= max_bytes_ ||
            line.size() > static_cast<std::size_t>(
                std::numeric_limits<std::streamsize>::max())) {
            record_write_failure();
            return false;
        }
        const std::size_t needed = line.size() + 1U;

        std::error_code ec;
        const bool active_exists = std::filesystem::exists(path_, ec);
        if (ec) {
            record_write_failure();
            return false;
        }

        std::uintmax_t current_size = 0;
        if (active_exists) {
            current_size = std::filesystem::file_size(path_, ec);
            if (ec) {
                record_write_failure();
                return false;
            }
        }

        if (current_size > max_bytes_ ||
            static_cast<std::uintmax_t>(needed) >
                static_cast<std::uintmax_t>(max_bytes_) - current_size) {
            if (!rotate_locked(active_exists)) {
                rotation_failures_.fetch_add(1, std::memory_order_relaxed);
                record_write_failure();
                return false;
            }
        }

        std::ofstream out(path_, std::ios::binary | std::ios::app);
        if (!out) {
            record_write_failure();
            return false;
        }

        out.write(line.data(), static_cast<std::streamsize>(line.size()));
        out.put('\n');
        out.flush();
        if (!out) {
            record_write_failure();
            return false;
        }

        lines_written_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    [[nodiscard]] LoggingStatus status() const noexcept {
        return {
            lines_written_.load(std::memory_order_relaxed),
            write_failures_.load(std::memory_order_relaxed),
            rotation_failures_.load(std::memory_order_relaxed)
        };
    }

private:
    bool rotate_locked(bool active_exists) {
        std::error_code ec;
        const std::filesystem::path backup(path_ + ".1");
        std::filesystem::remove(backup, ec);
        if (ec) return false;

        if (active_exists) {
            std::filesystem::rename(path_, backup, ec);
            if (ec) return false;
        }
        return true;
    }

    void record_write_failure() noexcept {
        write_failures_.fetch_add(1, std::memory_order_relaxed);
    }

    std::string path_;
    std::size_t max_bytes_;
    std::shared_ptr<std::mutex> path_mutex_;
    std::atomic<std::uint64_t> lines_written_{0};
    std::atomic<std::uint64_t> write_failures_{0};
    std::atomic<std::uint64_t> rotation_failures_{0};
};

} // namespace minishield
