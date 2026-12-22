#pragma once
#include "minishield/waf/core/module.hpp"
#include <string_view>

namespace minishield::waf {
inline constexpr std::size_t hard_max_waf_method_length = 256;
inline constexpr std::size_t hard_max_waf_scheme_length = 64;
inline constexpr std::size_t hard_max_waf_authority_length = 4096;
inline constexpr std::size_t hard_max_waf_protocol_length = 128;

namespace detail {
[[nodiscard]] inline bool is_token_char(unsigned char ch) noexcept {
    if ((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') ||
        (ch >= 'a' && ch <= 'z')) return true;
    switch (ch) {
        case '!': case '#': case '$': case '%': case '&':
        case '*': case '+': case '-': case '.': case '^':
        case '_': case '|': case '~': case 0x27: case 0x60: return true;
        default: return false;
    }
}
[[nodiscard]] inline bool is_scheme(std::string_view s) noexcept {
    if (s.empty()) return true;
    const auto alpha = [](unsigned char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    };
    const auto digit = [](unsigned char c) { return c >= '0' && c <= '9'; };
    if (!alpha(static_cast<unsigned char>(s.front()))) return false;
    for (const unsigned char ch : s) {
        if (!alpha(ch) && !digit(ch) && ch != '+' && ch != '.' && ch != '-')
            return false;
    }
    return true;
}
[[nodiscard]] inline bool is_lowercase_ascii(std::string_view s) noexcept {
    for (const unsigned char ch : s) if (ch >= 'A' && ch <= 'Z') return false;
    return true;
}
[[nodiscard]] inline bool is_forbidden_connection_header(std::string_view n) noexcept {
    return n == "connection" || n == "keep-alive" || n == "proxy-connection" ||
           n == "transfer-encoding" || n == "upgrade";
}
[[nodiscard]] inline ModuleResult reject(ReasonCode r, std::uint32_t id,
    RiskLevel risk = RiskLevel::High) noexcept {
    return ModuleResult{Action::Reject, risk, id, r};
}
[[nodiscard]] inline ModuleResult error(ReasonCode r) noexcept {
    return ModuleResult{Action::Error, RiskLevel::Critical, 0, r};
}
} // namespace detail

class RequestGuardModule final : public IModule {
public:
    [[nodiscard]] std::string_view id() const noexcept override {
        return "builtin.request-guard";
    }

    [[nodiscard]] ModuleResult inspect(
        const RequestView& r, const InspectionContext& c) const override {
        const auto& l = c.limits;
        if (!r.parser_validated) return detail::error(ReasonCode::ParserNotValidated);
        if (r.version == HttpVersion::Unknown)
            return detail::error(ReasonCode::UnknownProtocol);
        if (r.stream.reset) return detail::error(ReasonCode::StreamReset);

        if (r.version == HttpVersion::Http11 &&
            (r.stream.multiplexed || r.stream.id != 0))
            return detail::error(ReasonCode::InvalidStream);
        if (r.version == HttpVersion::Http2 &&
            (!r.stream.multiplexed || !r.stream.request_stream ||
             r.stream.id == 0 || (r.stream.id % 2U) == 0U))
            return detail::error(ReasonCode::InvalidStream);
        if (r.version == HttpVersion::Http3 &&
            (!r.stream.multiplexed || !r.stream.request_stream ||
             (r.stream.id % 4U) != 0U))
            return detail::error(ReasonCode::InvalidStream);

        if (r.method.empty())
            return detail::reject(ReasonCode::MissingMethod, 1001);
        if (r.method.size() > l.max_method_length)
            return detail::reject(ReasonCode::MethodTooLarge, 1002);
        for (const unsigned char ch : r.method) {
            if (!detail::is_token_char(ch))
                return detail::reject(ReasonCode::InvalidMethod, 1003);
        }
        if (r.scheme.size() > l.max_scheme_length)
            return detail::reject(ReasonCode::SchemeTooLarge, 1004);
        if (!detail::is_scheme(r.scheme))
            return detail::reject(ReasonCode::InvalidMethod, 1005);
        if (r.authority.size() > l.max_authority_length)
            return detail::reject(ReasonCode::AuthorityTooLarge, 1006);
        if (r.protocol.size() > l.max_protocol_length)
            return detail::reject(ReasonCode::InvalidConnectSemantics, 1007);
        for (const unsigned char ch : r.protocol) {
            if (!detail::is_token_char(ch))
                return detail::reject(ReasonCode::InvalidConnectSemantics, 1008);
        }

        const bool connect = r.method == "CONNECT";
        const bool multiplexed_http =
            r.version == HttpVersion::Http2 || r.version == HttpVersion::Http3;
        if (multiplexed_http && !connect && r.scheme.empty())
            return detail::reject(ReasonCode::MissingScheme, 1017);
        if (multiplexed_http && r.authority.empty())
            return detail::reject(ReasonCode::MissingAuthority, 1018);

        if (!connect && !r.protocol.empty())
            return detail::reject(ReasonCode::InvalidConnectSemantics, 1009);
        if (connect && r.version != HttpVersion::Http11) {
            const bool classic_connect = r.protocol.empty() &&
                !r.authority.empty() && r.scheme.empty() && r.target.empty();
            const bool extended_connect = !r.protocol.empty() &&
                !r.authority.empty() && !r.scheme.empty() && !r.target.empty();
            if (!classic_connect && !extended_connect)
                return detail::reject(ReasonCode::InvalidConnectSemantics, 1010);
        } else if (connect && r.version == HttpVersion::Http11) {
            if (!r.protocol.empty() || r.target.empty())
                return detail::reject(ReasonCode::InvalidConnectSemantics, 1011);
        } else if (r.target.empty()) {
            return detail::reject(ReasonCode::MissingTarget, 1012);
        }

        if (r.target.size() > l.max_target_length)
            return detail::reject(ReasonCode::TargetTooLarge, 1013);
        if (r.headers.size() > l.max_header_count)
            return detail::reject(ReasonCode::TooManyHeaders, 1014);
        if (r.body.bytes.size() > r.body.total_bytes_seen)
            return detail::error(ReasonCode::BodySizeMismatch);
        if (r.body.total_bytes_seen > l.max_body_bytes)
            return detail::reject(ReasonCode::PayloadTooLarge, 1015);

        switch (r.body.state) {
            case BodyState::Absent:
                if (!r.body.bytes.empty() || r.body.total_bytes_seen != 0)
                    return detail::error(ReasonCode::BodySizeMismatch);
                break;
            case BodyState::Streaming:
                return ModuleResult{Action::Pending, RiskLevel::Medium, 1016,
                                    ReasonCode::BodyIncomplete};
            case BodyState::Complete:
                if (r.body.bytes.size() != r.body.total_bytes_seen)
                    return detail::error(ReasonCode::BodySizeMismatch);
                break;
            case BodyState::Truncated:
                return detail::error(ReasonCode::BodyTruncated);
        }
        return {};
    }
};

class HeaderValidationModule final : public IModule {
public:
    [[nodiscard]] std::string_view id() const noexcept override {
        return "builtin.header-validation";
    }

    [[nodiscard]] ModuleResult inspect(
        const RequestView& r, const InspectionContext& c) const override {
        const auto& l = c.limits;
        // Bound work before iterating an attacker-controlled host view.
        if (r.headers.size() > l.max_header_count)
            return detail::reject(ReasonCode::TooManyHeaders, 2001);

        std::size_t total = 0;
        for (const auto& h : r.headers) {
            if (h.name.empty() || h.name.size() > l.max_header_name_length)
                return detail::reject(ReasonCode::HeaderNameInvalid, 2002);
            if (h.value.size() > l.max_header_value_length)
                return detail::reject(ReasonCode::HeaderTooLarge, 2003);
            if (total > l.max_total_header_bytes ||
                h.name.size() > l.max_total_header_bytes - total)
                return detail::reject(ReasonCode::HeaderTooLarge, 2004);
            total += h.name.size();
            if (h.value.size() > l.max_total_header_bytes - total)
                return detail::reject(ReasonCode::HeaderTooLarge, 2005);
            total += h.value.size();

            if (h.name.front() == ':')
                return detail::reject(ReasonCode::HeaderNameInvalid, 2006);
            for (const unsigned char ch : h.name) {
                if (!detail::is_token_char(ch))
                    return detail::reject(ReasonCode::HeaderNameInvalid, 2007);
            }
            if ((r.version == HttpVersion::Http2 || r.version == HttpVersion::Http3) &&
                !detail::is_lowercase_ascii(h.name))
                return detail::reject(ReasonCode::HeaderNameNotLowercase, 2008);
            if ((r.version == HttpVersion::Http2 || r.version == HttpVersion::Http3) &&
                detail::is_forbidden_connection_header(h.name))
                return detail::reject(ReasonCode::ConnectionHeaderForbidden, 2009);
            for (const unsigned char ch : h.value) {
                if ((ch < 0x20U && ch != 0x09U) || ch == 0x7FU)
                    return detail::reject(ReasonCode::HeaderValueInvalid, 2010);
            }
        }
        return {};
    }
};
} // namespace minishield::waf
