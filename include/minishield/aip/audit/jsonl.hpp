#pragma once

#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>

namespace minishield::detail {

inline void append_json_string(std::string& output, std::string_view value) {
    constexpr char hex[] = "0123456789abcdef";
    output.push_back('"');
    for (const unsigned char ch : value) {
        switch (ch) {
            case '"': output += "\\\""; break;
            case '\\': output += "\\\\"; break;
            case '\b': output += "\\b"; break;
            case '\f': output += "\\f"; break;
            case '\n': output += "\\n"; break;
            case '\r': output += "\\r"; break;
            case '\t': output += "\\t"; break;
            default:
                if (ch < 0x20U) {
                    output += "\\u00";
                    output.push_back(hex[(ch >> 4U) & 0x0FU]);
                    output.push_back(hex[ch & 0x0FU]);
                } else {
                    output.push_back(static_cast<char>(ch));
                }
        }
    }
    output.push_back('"');
}

inline std::uint64_t unix_time_ms() noexcept {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
}

inline std::string finding_status_name(int status) {
    switch (status) {
        case 0: return "NEW";
        case 1: return "KNOWN";
        case 2: return "UPDATED";
        case 3: return "UNCONFIRMED";
        case 4: return "NEEDS_REVIEW";
        default: return "NEEDS_REVIEW";
    }
}

} // namespace minishield::detail
