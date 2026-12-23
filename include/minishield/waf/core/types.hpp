#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace minishield::waf {
enum class HttpVersion : std::uint8_t { Unknown, Http11, Http2, Http3 };
enum class BodyState : std::uint8_t { Absent, Streaming, Complete, Truncated };
enum class Action : std::uint8_t { Allow, Monitor, Reject, Pending, Error };
enum class RiskLevel : std::uint8_t { Low, Medium, High, Critical };
enum class ReasonCode : std::uint16_t {
    None, ParserNotValidated, UnknownProtocol, InvalidStream, StreamReset,
    MissingMethod, MethodTooLarge, MissingTarget, InvalidMethod, TooManyHeaders,
    HeaderNameInvalid, HeaderNameNotLowercase, HeaderValueInvalid,
    HeaderTooLarge, ConnectionHeaderForbidden, TargetTooLarge, PayloadTooLarge,
    SchemeTooLarge, AuthorityTooLarge, InvalidConnectSemantics,
    BodyIncomplete, BodyTruncated, BodySizeMismatch, ModuleException,
    ModuleReportedError, EngineUnavailable, EngineException, InvalidEngineDecision,
    MissingScheme, MissingAuthority, DuplicateHost, HostAuthorityMismatch,
    DuplicateContentLength, InvalidContentLength, ContentLengthMismatch,
    ConflictingMessageFraming, UnsupportedTransferEncoding, InvalidTeHeader,
    // Appended to preserve the numeric values of all existing reason codes.
    InvalidBodyState, MissingHost, InvalidHost
};

// Non-owning views. Referenced storage must remain alive and immutable until
// the synchronous inspect() call returns.
struct HeaderView { std::string_view name; std::string_view value; };
struct ClientIdentity { std::string_view stable_key; bool authenticated = false; };
struct StreamMetadata {
    std::uint64_t id = 0;
    bool multiplexed = false;
    bool request_stream = true;
    bool reset = false;
};
struct BodyView {
    std::string_view bytes;
    std::size_t total_bytes_seen = 0;
    BodyState state = BodyState::Absent;
};
struct RequestView {
    HttpVersion version = HttpVersion::Unknown;
    std::string_view method, scheme, authority, target, protocol;
    std::span<const HeaderView> headers;
    BodyView body;
    ClientIdentity client;
    StreamMetadata stream;
    std::uint64_t request_id = 0;
    bool parser_validated = false;
};
struct WafLimits {
    std::size_t max_method_length = 32;
    std::size_t max_scheme_length = 16;
    std::size_t max_authority_length = 1024;
    std::size_t max_protocol_length = 64;
    std::size_t max_header_count = 64;
    std::size_t max_header_name_length = 256;
    std::size_t max_header_value_length = 8192;
    std::size_t max_total_header_bytes = 64U * 1024U;
    std::size_t max_target_length = 8192;
    std::size_t max_body_bytes = 1U * 1024U * 1024U;
};
struct ModuleResult {
    Action action = Action::Allow;
    RiskLevel risk = RiskLevel::Low;
    std::uint32_t rule_id = 0;
    ReasonCode reason = ReasonCode::None;
};
struct Decision {
    Action action = Action::Error;
    RiskLevel risk = RiskLevel::Critical;
    std::uint32_t rule_id = 0;
    ReasonCode reason = ReasonCode::EngineUnavailable;
    std::string_view module_id;
};
struct InspectionContext { const WafLimits& limits; };
} // namespace minishield::waf
