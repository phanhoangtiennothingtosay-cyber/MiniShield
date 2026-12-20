#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>

namespace minishield {

struct AIPConfig {
    std::string session_id = "local-session";
    std::size_t max_events = 128;
    std::size_t max_findings = 32;
    std::size_t max_audit_bytes = 64U * 1024U;
    std::size_t max_field_bytes = 512;
};

namespace detail {

inline constexpr std::size_t aip_hard_max_events = 4096;
inline constexpr std::size_t aip_hard_max_findings = 128;
inline constexpr std::size_t aip_hard_max_audit_bytes = 1024U * 1024U;
inline constexpr std::size_t aip_hard_max_field_bytes = 1024;

// JSON strings must be valid UTF-8. Reject malformed, overlong, surrogate,
// and out-of-range code points before serializing externally supplied text.
inline bool valid_utf8(std::string_view value) noexcept {
    std::size_t i = 0;
    while (i < value.size()) {
        const auto lead = static_cast<unsigned char>(value[i]);
        if (lead <= 0x7FU) {
            ++i;
            continue;
        }

        std::size_t continuation_count = 0;
        std::uint32_t code_point = 0;
        std::uint32_t minimum = 0;
        if (lead >= 0xC2U && lead <= 0xDFU) {
            continuation_count = 1;
            code_point = lead & 0x1FU;
            minimum = 0x80U;
        } else if (lead >= 0xE0U && lead <= 0xEFU) {
            continuation_count = 2;
            code_point = lead & 0x0FU;
            minimum = 0x800U;
        } else if (lead >= 0xF0U && lead <= 0xF4U) {
            continuation_count = 3;
            code_point = lead & 0x07U;
            minimum = 0x10000U;
        } else {
            return false;
        }

        if (value.size() - i - 1U < continuation_count) return false;
        for (std::size_t j = 1; j <= continuation_count; ++j) {
            const auto byte = static_cast<unsigned char>(value[i + j]);
            if ((byte & 0xC0U) != 0x80U) return false;
            code_point = (code_point << 6U) | (byte & 0x3FU);
        }

        if (code_point < minimum || code_point > 0x10FFFFU ||
            (code_point >= 0xD800U && code_point <= 0xDFFFU)) {
            return false;
        }
        i += continuation_count + 1U;
    }
    return true;
}

inline bool valid_aip_config(const AIPConfig& config) noexcept {
    return !config.session_id.empty() &&
           valid_utf8(config.session_id) &&
           config.session_id.size() <= config.max_field_bytes &&
           config.session_id.size() <= aip_hard_max_field_bytes &&
           config.max_events > 0 &&
           config.max_events <= aip_hard_max_events &&
           config.max_findings > 0 &&
           config.max_findings <= aip_hard_max_findings &&
           config.max_audit_bytes >= 128 &&
           config.max_audit_bytes <= aip_hard_max_audit_bytes &&
           config.max_field_bytes > 0 &&
           config.max_field_bytes <= aip_hard_max_field_bytes;
}

} // namespace detail
} // namespace minishield
