#pragma once
#include "minishield/waf/core/protocol_adapter.hpp"
namespace minishield::waf {
class Http2Adapter {
public:
    [[nodiscard]] static AdaptResult adapt(const HostParsedRequest& request) noexcept {
        return adapt_parsed_request(HttpVersion::Http2, request);
    }
};
} // namespace minishield::waf
