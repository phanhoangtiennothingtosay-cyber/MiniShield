#pragma once
#include "minishield/waf/core/types.hpp"
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace minishield::waf {

// Metadata-only audit record. No body or raw header values are exposed.
struct WafAuditEvent {
    std::uint64_t request_id = 0;
    HttpVersion protocol = HttpVersion::Unknown;
    Action action = Action::Error;
    RiskLevel risk = RiskLevel::Critical;
    ReasonCode reason = ReasonCode::None;
    std::uint32_t rule_id = 0;
    std::string_view module_id;
    std::string_view authenticated_client_key;
    std::size_t header_count = 0;
    std::size_t body_bytes_seen = 0;
};

// record() is called synchronously from inspect() and may run concurrently
// from multiple request workers. Implementations must be thread-safe and must
// not retain string_views after record() returns.
class IAuditSink {
public:
    virtual ~IAuditSink() = default;
    virtual void record(const WafAuditEvent& event) = 0;
};

} // namespace minishield::waf
