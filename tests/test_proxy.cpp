#include <minishield/waf.hpp>
#include <array>
#include <iostream>
#include <string>
namespace {
int failures=0;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "#x"\n";++failures;}}while(false)
using namespace minishield::waf::proxy;
void ip_tests(){
    IpAddress ip;
    CHECK(IpAddress::parse("192.0.2.10",ip));CHECK(ip.to_string()=="192.0.2.10");
    CHECK(!IpAddress::parse("192.000.2.10",ip));CHECK(!IpAddress::parse("192.0.2.256",ip));
    CHECK(IpAddress::parse("2001:db8::1",ip));CHECK(ip.to_string()=="2001:db8::1");
    CHECK(IpAddress::parse("::",ip));CHECK(ip.to_string()=="::");
    CHECK(IpAddress::parse("::ffff:192.0.2.1",ip));CHECK(ip.to_string()=="::ffff:c000:201");
    CHECK(!IpAddress::parse("2001:::1",ip));CHECK(!IpAddress::parse("fe80::1%eth0",ip));
    ProxyTrustManager zero_route;CHECK(!zero_route.add_trusted_proxy("0.0.0.0/0"));CHECK(!zero_route.add_trusted_proxy("::/0"));CHECK(zero_route.add_trusted_proxy("10.0.0.0/8"));
    IpCidr cidr;CHECK(IpCidr::parse("10.20.30.99/24",cidr));
    CHECK(IpAddress::parse("10.20.30.1",ip));CHECK(cidr.contains(ip));
    CHECK(IpAddress::parse("10.20.31.1",ip));CHECK(!cidr.contains(ip));
    CHECK(IpCidr::parse("2001:db8:abcd::/48",cidr));
    CHECK(IpAddress::parse("2001:db8:abcd::1234",ip));CHECK(cidr.contains(ip));
    CHECK(IpAddress::parse("2001:db8:abce::1",ip));CHECK(!cidr.contains(ip));
    CHECK(!IpCidr::parse("10.0.0.0/33",cidr));CHECK(!IpCidr::parse("10.0.0.0/-1",cidr));
}
void proxy_tests(){
    ProxyTrustManager unconfigured;CHECK(!unconfigured.resolve("not-an-ip","",0));CHECK(unconfigured.seal());
    auto result=unconfigured.resolve("198.51.100.20","203.0.113.99",1);
    CHECK(result);CHECK(result.client.to_string()=="198.51.100.20");CHECK(!result.used_forwarded_for);
    ProxyTrustManager manager;
    CHECK(manager.add_trusted_proxy("10.0.0.0/8"));CHECK(manager.add_trusted_proxy("2001:db8:ffff::/48"));
    CHECK(manager.set_forwarded_header_mode(ForwardedHeaderMode::XForwardedFor));CHECK(manager.set_max_hops(4));CHECK(manager.seal());
    result=manager.resolve("198.51.100.20","203.0.113.99",1);
    CHECK(result);CHECK(result.client.to_string()=="198.51.100.20"); // spoof from untrusted peer ignored
    result=manager.resolve("10.0.0.9","198.51.100.7, 10.1.2.3",1);
    CHECK(result);CHECK(result.client.to_string()=="198.51.100.7");CHECK(result.used_forwarded_for);CHECK(result.forwarded_hops==2);
    result=manager.resolve("10.0.0.9","198.51.100.7, 203.0.113.8, 10.1.2.3",1);
    CHECK(result);CHECK(result.client.to_string()=="203.0.113.8");
    result=manager.resolve("10.0.0.9","2001:db8:ffff::4",1);CHECK(!result&&result.error==ProxyError::NoUntrustedClient);
    CHECK(!manager.add_trusted_proxy("192.0.2.0/24"));
    ProxyTrustManager strict;CHECK(strict.add_trusted_proxy("10.0.0.0/8"));
    CHECK(strict.set_forwarded_header_mode(ForwardedHeaderMode::XForwardedFor));CHECK(strict.set_max_hops(2));CHECK(strict.seal());
    result=strict.resolve("10.0.0.1","",0);CHECK(!result&&result.error==ProxyError::ForwardedHeaderMissing);
    result=strict.resolve("10.0.0.1","198.51.100.1",2);CHECK(!result&&result.error==ProxyError::DuplicateForwardedHeader);
    result=strict.resolve("10.0.0.1","198.51.100.1,",1);CHECK(!result&&result.error==ProxyError::InvalidForwardedAddress);
    result=strict.resolve("10.0.0.1","198.51.100.1,10.0.0.2,10.0.0.3",1);CHECK(!result&&result.error==ProxyError::TooManyHops);
    result=strict.resolve("10.0.0.1","unknown",1);CHECK(!result&&result.error==ProxyError::InvalidForwardedAddress);
    result=strict.resolve("10.0.0.1",std::string(2049,'1'),1);CHECK(!result&&result.error==ProxyError::ForwardedHeaderTooLarge);
}
void framing_tests(){
    using namespace minishield::waf;
    BuiltinWafEngine engine;CHECK(engine.initialize());
    RequestView r;r.version=HttpVersion::Http11;r.method="POST";r.scheme="https";r.authority="example.test";r.target="/";r.parser_validated=true;
    const std::array<HeaderView,1> badhost{{{"host","evil.test"}}};r.headers=badhost;
    CHECK(engine.inspect(r).reason==ReasonCode::HostAuthorityMismatch);
    const std::array<HeaderView,2> duphost{{{"host","example.test"},{"Host","example.test"}}};r.headers=duphost;
    CHECK(engine.inspect(r).reason==ReasonCode::DuplicateHost);
    const std::array<HeaderView,3> dupcl{{{"host","example.test"},{"content-length","3"},{"content-length","3"}}};r.headers=dupcl;
    CHECK(engine.inspect(r).reason==ReasonCode::DuplicateContentLength);
    const std::array<HeaderView,3> mixed_case_cl{{{"host","example.test"},{"content-length","3"},{"Content-Length","3"}}};
    r.headers=mixed_case_cl;
    CHECK(engine.inspect(r).reason==ReasonCode::DuplicateContentLength);
    const std::array<HeaderView,2> badcl{{{"host","example.test"},{"content-length","3x"}}};r.headers=badcl;
    CHECK(engine.inspect(r).reason==ReasonCode::InvalidContentLength);
    const std::array<HeaderView,2> cl{{{"host","example.test"},{"content-length","2"}}};r.headers=cl;r.body=BodyView{"abc",3,BodyState::Complete};
    CHECK(engine.inspect(r).reason==ReasonCode::ContentLengthMismatch);
    const std::array<HeaderView,3> conflict{{{"host","example.test"},{"content-length","3"},{"transfer-encoding","chunked"}}};r.headers=conflict;r.body=BodyView{};
    CHECK(engine.inspect(r).reason==ReasonCode::ConflictingMessageFraming);
    const std::array<HeaderView,2> unsupported{{{"host","example.test"},{"transfer-encoding","gzip, chunked"}}};r.headers=unsupported;
    CHECK(engine.inspect(r).reason==ReasonCode::UnsupportedTransferEncoding);
    const std::array<HeaderView,3> mixed_case_te{{{"host","example.test"},{"transfer-encoding","chunked"},{"Transfer-Encoding","chunked"}}};
    r.headers=mixed_case_te;
    CHECK(engine.inspect(r).reason==ReasonCode::UnsupportedTransferEncoding);
    const std::array<HeaderView,2> chunked{{{"host","example.test"},{"Transfer-Encoding","Chunked"}}};r.headers=chunked;
    CHECK(engine.inspect(r).action==Action::Allow);
    auto h2=r;h2.version=HttpVersion::Http2;h2.stream=StreamMetadata{1,true,true,false};
    const std::array<HeaderView,1> legalte{{{"te","trailers"}}};h2.headers=legalte;CHECK(engine.inspect(h2).action==Action::Allow);
    const std::array<HeaderView,1> badte{{{"te","gzip"}}};h2.headers=badte;CHECK(engine.inspect(h2).action==Action::Reject);
    engine.shutdown();
}
}
int main(){ip_tests();proxy_tests();framing_tests();if(failures)return 1;std::cout<<"MiniShield proxy/WAF security tests passed\n";return 0;}
