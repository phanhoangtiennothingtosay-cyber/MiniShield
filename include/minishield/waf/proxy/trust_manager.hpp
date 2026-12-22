#pragma once
#include "minishield/waf/proxy/ip_address.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>
namespace minishield::waf::proxy {
inline constexpr std::size_t hard_max_trusted_proxy_networks=64;
inline constexpr std::size_t hard_max_forwarded_hops=16;
inline constexpr std::size_t hard_max_forwarded_header_bytes=2048;
enum class ForwardedHeaderMode : std::uint8_t { Disabled, XForwardedFor };
enum class ProxyError : std::uint8_t {
    None, NotInitialized, InvalidPeerAddress, ForwardedHeaderMissing,
    DuplicateForwardedHeader, ForwardedHeaderTooLarge, TooManyHops,
    InvalidForwardedAddress, NoUntrustedClient
};
struct ProxyResolution {
    ProxyError error=ProxyError::NotInitialized;
    IpAddress peer{},client{};
    std::uint8_t forwarded_hops=0;
    bool used_forwarded_for=false;
    [[nodiscard]] explicit operator bool() const noexcept{return error==ProxyError::None;}
};
// Trust resolver only: no sockets, listeners, forwarding, TLS termination, or tunnels.
class ProxyTrustManager {
public:
    [[nodiscard]] bool set_forwarded_header_mode(ForwardedHeaderMode mode) noexcept {
        if(sealed_||(mode!=ForwardedHeaderMode::Disabled&&mode!=ForwardedHeaderMode::XForwardedFor))return false;
        mode_=mode;return true;
    }
    [[nodiscard]] bool set_max_hops(std::size_t hops) noexcept {
        if(sealed_||hops==0||hops>hard_max_forwarded_hops)return false;max_hops_=hops;return true;
    }
    [[nodiscard]] bool add_trusted_proxy(std::string_view cidr_text) noexcept {
        if(sealed_||network_count_>=hard_max_trusted_proxy_networks)return false;IpCidr candidate;
        if(!IpCidr::parse(cidr_text,candidate)||candidate.prefix==0)return false;
        for(std::size_t i=0;i<network_count_;++i)
            if(networks_[i].prefix==candidate.prefix&&networks_[i].network==candidate.network)return false;
        networks_[network_count_++]=candidate;return true;
    }
    [[nodiscard]] bool remove_trusted_proxy(std::string_view cidr_text) noexcept {
        if(sealed_)return false;IpCidr candidate;if(!IpCidr::parse(cidr_text,candidate))return false;
        for(std::size_t i=0;i<network_count_;++i)if(networks_[i].prefix==candidate.prefix&&networks_[i].network==candidate.network){
            for(std::size_t j=i+1;j<network_count_;++j)networks_[j-1]=networks_[j];--network_count_;return true;
        }return false;
    }
    [[nodiscard]] bool seal() noexcept{if(sealed_)return false;sealed_=true;return true;}
    [[nodiscard]] bool sealed() const noexcept{return sealed_;}
    [[nodiscard]] std::size_t trusted_proxy_count() const noexcept{return network_count_;}
    [[nodiscard]] bool is_trusted(const IpAddress& address) const noexcept {
        for(std::size_t i=0;i<network_count_;++i)if(networks_[i].contains(address))return true;return false;
    }
    // peer_address MUST come from the accepted socket, never from an HTTP header.
    // Count duplicate parsed X-Forwarded-For fields before passing their combined value.
    [[nodiscard]] ProxyResolution resolve(std::string_view peer_address,std::string_view forwarded_for,
        std::size_t forwarded_for_header_count) const noexcept {
        ProxyResolution result;if(!sealed_)return result;
        if(!IpAddress::parse(peer_address,result.peer)){result.error=ProxyError::InvalidPeerAddress;return result;}
        // An untrusted immediate peer cannot influence client identity with XFF.
        if(mode_==ForwardedHeaderMode::Disabled||!is_trusted(result.peer)){
            result.client=result.peer;result.error=ProxyError::None;return result;
        }
        if(forwarded_for_header_count>1){result.error=ProxyError::DuplicateForwardedHeader;return result;}
        if(forwarded_for_header_count==0||forwarded_for.empty()){result.error=ProxyError::ForwardedHeaderMissing;return result;}
        if(forwarded_for.size()>hard_max_forwarded_header_bytes){result.error=ProxyError::ForwardedHeaderTooLarge;return result;}
        std::array<IpAddress,hard_max_forwarded_hops> chain{};std::size_t count=0,pos=0;
        while(pos<=forwarded_for.size()){
            const auto comma=forwarded_for.find(',',pos),stop=comma==std::string_view::npos?forwarded_for.size():comma;
            auto token=forwarded_for.substr(pos,stop-pos);
            while(!token.empty()&&(token.front()==' '||token.front()=='\t'))token.remove_prefix(1);
            while(!token.empty()&&(token.back()==' '||token.back()=='\t'))token.remove_suffix(1);
            if(token.empty()){result.error=ProxyError::InvalidForwardedAddress;return result;}
            if(count>=max_hops_||count>=chain.size()){result.error=ProxyError::TooManyHops;return result;}
            if(!IpAddress::parse(token,chain[count])){result.error=ProxyError::InvalidForwardedAddress;return result;}
            ++count;if(comma==std::string_view::npos)break;pos=comma+1;
        }
        // Walk from the immediate trusted edge towards the origin; stop at first untrusted hop.
        for(std::size_t i=count;i>0;--i)if(!is_trusted(chain[i-1])){
            result.client=chain[i-1];result.forwarded_hops=static_cast<std::uint8_t>(count);
            result.used_forwarded_for=true;result.error=ProxyError::None;return result;
        }
        result.error=ProxyError::NoUntrustedClient;return result;
    }
private:
    std::array<IpCidr,hard_max_trusted_proxy_networks> networks_{};
    std::size_t network_count_=0,max_hops_=8;
    ForwardedHeaderMode mode_=ForwardedHeaderMode::Disabled;
    bool sealed_=false;
};
} // namespace minishield::waf::proxy
