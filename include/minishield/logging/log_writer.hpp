#pragma once

#include <cstddef>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>

namespace minishield {

// Synchronous, bounded append-only writer. Callers should keep logging off
// latency-critical paths or provide an asynchronous sink in their application.
class LogWriter {
public:
    explicit LogWriter(std::string path = "minishield.log",
                       std::size_t max_bytes = 8U * 1024U * 1024U)
        : path_(std::move(path)), max_bytes_(max_bytes) {}

    bool write_line(std::string_view line) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (path_.empty() || max_bytes_ == 0) return false;

        std::error_code ec;
        const auto current = std::filesystem::exists(path_, ec)
            ? std::filesystem::file_size(path_, ec) : 0U;
        if (ec) return false;

        const std::size_t needed = line.size() + 1U;
        if (needed > max_bytes_) return false;
        if (current > max_bytes_ || needed > max_bytes_ - current) {
            rotate_locked();
        }

        std::ofstream out(path_, std::ios::binary | std::ios::app);
        if (!out) return false;
        out.write(line.data(), static_cast<std::streamsize>(line.size()));
        out.put('\n');
        out.flush();
        return static_cast<bool>(out);
    }

private:
    void rotate_locked() {
        std::error_code ec;
        const auto backup = std::filesystem::path(path_ + ".1");
        std::filesystem::remove(backup, ec);
        ec.clear();
        if (std::filesystem::exists(path_, ec) && !ec) {
            std::filesystem::rename(path_, backup, ec);
        }
    }

    std::string path_;
    std::size_t max_bytes_;
    std::mutex mutex_;
};

} // namespace minishield
