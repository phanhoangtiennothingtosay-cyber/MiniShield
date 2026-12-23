#pragma once
#include "minishield/waf/core/module.hpp"
#include <string_view>
#include <limits>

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
[[nodiscard]] inline std::string_view trim_ows(std::string_view value) noexcept {
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1);
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) value.remove_suffix(1);
    return value;
}
[[nodiscard]] inline bool ascii_iequal(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        auto x = static_cast<unsigned char>(a[i]), y = static_cast<unsigned char>(b[i]);
        if (x >= 'A' && x <= 'Z') x = static_cast<unsigned char>(x + ('a' - 'A'));
        if (y >= 'A' && y <= 'Z') y = static_cast<unsigned char>(y + ('a' - 'A'));
        if (x != y) return false;
    }
    return true;
}
[[nodiscard]] inline bool parse_content_length(std::string_view value, std::size_t& output) noexcept {
    value = trim_ows(value);
    if (value.empty()) return false;
    std::size_t parsed = 0;
    for (const char raw : value) {
        const auto ch = static_cast<unsigned char>(raw);
        if (ch < '0' || ch > '9') return false;
        const auto digit = static_cast<std::size_t>(ch - '0');
        if (parsed > (std::numeric_limits<std::size_t>::max() - digit) / 10U) return false;
        parsed = parsed * 10U + digit;
    }
    output = parsed;
    return true;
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
        switch (r.version) {
            case HttpVersion::Http11:
            case HttpVersion::Http2:
            case HttpVersion::Http3:
                break;
            case HttpVersion::Unknown:
            default:
                return detail::error(ReasonCode::UnknownProtocol);
        }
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
            default:
                return detail::error(ReasonCode::InvalidBodyState);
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
        std::size_t host_count = 0, content_length_count = 0, transfer_encoding_count = 0;
        std::string_view host_value, content_length_value, transfer_encoding_value;
        for (const auto& h : r.headers) {
            if (h.name.empty() || h.name.size() > l.max_header_name_length)
                return detail::reject(ReasonCode::HeaderNameInvalid, 2002);
            if (h.value.size() > l.max_header_value_length)
                return detail::reject(ReasonCode::HeaderTooLarge, 2003);
            if (detail::ascii_iequal(h.name, "host")) { ++host_count; host_value = h.value; }
            else if (detail::ascii_iequal(h.name, "content-length")) { ++content_length_count; content_length_value = h.value; }
            else if (detail::ascii_iequal(h.name, "transfer-encoding")) { ++transfer_encoding_count; transfer_encoding_value = h.value; }
            if ((r.version == HttpVersion::Http2 || r.version == HttpVersion::Http3) &&
                h.name == "te" && !detail::ascii_iequal(detail::trim_ows(h.value), "trailers"))
                return detail::reject(ReasonCode::InvalidTeHeader, 2015);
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
        if (host_count > 1) return detail::reject(ReasonCode::DuplicateHost, 2011);
        if (r.version == HttpVersion::Http11) {
            if (host_count == 0)
                return detail::reject(ReasonCode::MissingHost, 2019);
            if (detail::trim_ows(host_value).empty())
                return detail::reject(ReasonCode::InvalidHost, 2020);
        }
        if (host_count == 1 && !r.authority.empty() &&
            !detail::ascii_iequal(detail::trim_ows(host_value), r.authority))
            return detail::reject(ReasonCode::HostAuthorityMismatch, 2012);
        if (content_length_count > 1)
            return detail::reject(ReasonCode::DuplicateContentLength, 2013);
        if (transfer_encoding_count > 1)
            return detail::reject(ReasonCode::UnsupportedTransferEncoding, 2014);
        if (content_length_count != 0 && transfer_encoding_count != 0)
            return detail::reject(ReasonCode::ConflictingMessageFraming, 2015);
        if (transfer_encoding_count != 0) {
            if (r.version != HttpVersion::Http11 ||
                !detail::ascii_iequal(detail::trim_ows(transfer_encoding_value), "chunked"))
                return detail::reject(ReasonCode::UnsupportedTransferEncoding, 2016);
        }
        if (content_length_count != 0) {
            std::size_t declared_length = 0;
            if (!detail::parse_content_length(content_length_value, declared_length))
                return detail::reject(ReasonCode::InvalidContentLength, 2017);
            if (declared_length > l.max_body_bytes || r.body.total_bytes_seen > declared_length ||
                (r.body.state == BodyState::Complete && r.body.total_bytes_seen != declared_length) ||
                (r.body.state == BodyState::Absent && declared_length != 0))
                return detail::reject(ReasonCode::ContentLengthMismatch, 2018);
        }
        return {};
    }
};
} // namespace minishield::waf
