#pragma once
#include "minishield/waf/core/types.hpp"
namespace minishield::waf {
enum class AdapterError : std::uint8_t {
    None, ProtocolMismatch, ParserNotValidated, HeadersNotDecoded,
    InvalidStream, StreamReset
};
struct HostParsedRequest {
    RequestView request;
    bool headers_decoded = false;
};
struct AdaptResult {
    RequestView request;
    AdapterError error = AdapterError::None;
    [[nodiscard]] explicit operator bool() const noexcept {
        return error == AdapterError::None;
    }
};
[[nodiscard]] inline AdaptResult adapt_parsed_request(
    HttpVersion expected, const HostParsedRequest& host) noexcept {
    const auto& r = host.request;
    if (r.version != expected) return AdaptResult{{}, AdapterError::ProtocolMismatch};
    if (!r.parser_validated) return AdaptResult{{}, AdapterError::ParserNotValidated};
    if (r.stream.reset) return AdaptResult{{}, AdapterError::StreamReset};
    if (expected == HttpVersion::Http2 || expected == HttpVersion::Http3) {
        if (!host.headers_decoded) return AdaptResult{{}, AdapterError::HeadersNotDecoded};
        if (!r.stream.multiplexed || !r.stream.request_stream)
            return AdaptResult{{}, AdapterError::InvalidStream};
        if (expected == HttpVersion::Http2 &&
            (r.stream.id == 0 || (r.stream.id % 2U) == 0U))
            return AdaptResult{{}, AdapterError::InvalidStream};
        if (expected == HttpVersion::Http3 && r.stream.id % 4U != 0U)
            return AdaptResult{{}, AdapterError::InvalidStream};
        // HTTP/3 client-initiated bidirectional stream ID 0 is valid.
    } else if (expected == HttpVersion::Http11) {
        if (r.stream.multiplexed || r.stream.id != 0)
            return AdaptResult{{}, AdapterError::InvalidStream};
    } else {
        return AdaptResult{{}, AdapterError::ProtocolMismatch};
    }
    return AdaptResult{r, AdapterError::None};
}
} // namespace minishield::waf
