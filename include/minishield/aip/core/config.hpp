#pragma once

#include <cstddef>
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

inline bool valid_aip_config(const AIPConfig& config) noexcept {
    return !config.session_id.empty() &&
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
