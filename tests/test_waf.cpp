#include <minishield/waf.hpp>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <utility>
#include <array>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace {
int failures = 0;
#define CHECK(condition) do { \
    if (!(condition)) { \
        std::cerr << "FAIL: " << __FILE__ << ':' << __LINE__ \
                  << ": " #condition << '\n'; \
        ++failures; \
    } \
} while (false)

class ThrowingModule final : public minishield::waf::IModule {
public:
    explicit ThrowingModule(std::string_view id, bool required = true)
        : id_(id), required_(required) {}
    [[nodiscard]] std::string_view id() const noexcept override { return id_; }
    [[nodiscard]] bool required() const noexcept override { return required_; }
    [[nodiscard]] minishield::waf::ModuleResult inspect(
        const minishield::waf::RequestView&,
        const minishield::waf::InspectionContext&) const override {
        throw std::runtime_error("test module failure");
    }
private:
    std::string_view id_;
    bool required_;
};

class DynamicIdModule final : public minishield::waf::IModule {
public:
    explicit DynamicIdModule(std::string id) : id_(std::move(id)) {}
    [[nodiscard]] std::string_view id() const noexcept override { return id_; }
    [[nodiscard]] minishield::waf::ModuleResult inspect(
        const minishield::waf::RequestView&,
        const minishield::waf::InspectionContext&) const override {
        return {};
    }
private:
    std::string id_;
};

class FixedRejectModule final : public minishield::waf::IModule {
public:
    explicit FixedRejectModule(std::string_view id) : id_(id) {}
    [[nodiscard]] std::string_view id() const noexcept override { return id_; }
    [[nodiscard]] minishield::waf::ModuleResult inspect(
        const minishield::waf::RequestView&,
        const minishield::waf::InspectionContext&) const override {
        using namespace minishield::waf;
        return ModuleResult{Action::Reject, RiskLevel::High, 77,
                            ReasonCode::ModuleReportedError};
    }
private:
    std::string_view id_;
};

class RejectingEngine final : public minishield::waf::IWafEngine {
public:
    [[nodiscard]] std::string_view name() const noexcept override {
        return "test.rejecting-engine";
    }
    [[nodiscard]] bool initialize() override { ready_ = true; return true; }
    void shutdown() noexcept override { ready_ = false; }
    [[nodiscard]] minishield::waf::Decision inspect(
        const minishield::waf::RequestView&) const override {
        if (!ready_) throw std::runtime_error("engine is not ready");
        using namespace minishield::waf;
        return Decision{Action::Reject, RiskLevel::High, 9001,
                        ReasonCode::ModuleReportedError, "test.custom-engine"};
    }
private:
    bool ready_ = false;
};

class ThrowingAuditSink final : public minishield::waf::IAuditSink {
public:
    void record(const minishield::waf::WafAuditEvent&) override {
        throw std::runtime_error("audit sink failure");
    }
};

class InvalidDecisionEngine final : public minishield::waf::IWafEngine {
public:
    [[nodiscard]] std::string_view name() const noexcept override {
        return "test.invalid-engine";
    }
    [[nodiscard]] bool initialize() override { return true; }
    void shutdown() noexcept override {}
    [[nodiscard]] minishield::waf::Decision inspect(
        const minishield::waf::RequestView&) const override {
        using namespace minishield::waf;
        return Decision{static_cast<Action>(255), RiskLevel::Low, 0,
                        ReasonCode::None, "test.invalid-engine"};
    }
};

minishield::waf::RequestView make_request(
    minishield::waf::HttpVersion version = minishield::waf::HttpVersion::Http11,
    std::span<const minishield::waf::HeaderView> headers = {}) {
    using namespace minishield::waf;
    RequestView request;
    request.version = version;
    request.method = "GET";
    request.scheme = "https";
    request.authority = "example.test";
    request.target = "/";
    if (headers.empty() && version == HttpVersion::Http11) {
        static constexpr std::array<HeaderView, 1> default_h1_headers{{
            {"host", "example.test"}
        }};
        request.headers = std::span<const HeaderView>(default_h1_headers);
    } else {
        request.headers = headers;
    }
    request.body = BodyView{};
    request.client = ClientIdentity{"test-client", true};
    request.parser_validated = true;
    if (version == HttpVersion::Http2)
        request.stream = StreamMetadata{1, true, true, false};
    else if (version == HttpVersion::Http3)
        request.stream = StreamMetadata{0, true, true, false};
    return request;
}

void test_protocol_adapters() {
    using namespace minishield::waf;
    const std::array<HeaderView, 1> headers{{{"host", "example.test"}}};

    auto h1 = make_request(HttpVersion::Http11, headers);
    auto h1_result = Http11Adapter::adapt(HostParsedRequest{h1, false});
    CHECK(static_cast<bool>(h1_result));
    CHECK(h1_result.request.version == HttpVersion::Http11);

    auto h2 = make_request(HttpVersion::Http2, headers);
    auto h2_missing_decode = Http2Adapter::adapt(HostParsedRequest{h2, false});
    CHECK(!h2_missing_decode);
    CHECK(h2_missing_decode.error == AdapterError::HeadersNotDecoded);
    CHECK(static_cast<bool>(Http2Adapter::adapt(HostParsedRequest{h2, true})));

    h2.stream.id = 0;
    CHECK(Http2Adapter::adapt(HostParsedRequest{h2, true}).error ==
          AdapterError::InvalidStream);
    h2.stream.id = 2; // Server-initiated streams are not request streams here.
    CHECK(Http2Adapter::adapt(HostParsedRequest{h2, true}).error ==
          AdapterError::InvalidStream);
    h2.stream.id = 3;
    CHECK(static_cast<bool>(Http2Adapter::adapt(HostParsedRequest{h2, true})));

    auto h3 = make_request(HttpVersion::Http3, headers);
    auto h3_result = Http3Adapter::adapt(HostParsedRequest{h3, true});
    CHECK(static_cast<bool>(h3_result));
    CHECK(h3_result.request.stream.id == 0); // Valid HTTP/3 request stream.
    h3.stream.id = 1;
    CHECK(Http3Adapter::adapt(HostParsedRequest{h3, true}).error ==
          AdapterError::InvalidStream);

    h1.parser_validated = false;
    CHECK(Http11Adapter::adapt(HostParsedRequest{h1, false}).error ==
          AdapterError::ParserNotValidated);
}

void test_builtin_waf_decisions() {
    using namespace minishield::waf;
    const std::array<HeaderView, 1> headers{{{"host", "example.test"}}};
    BuiltinWafEngine engine;
    CHECK(engine.module_count() == 2);
    CHECK(engine.initialize());

    auto valid = make_request(HttpVersion::Http11, headers);
    CHECK(engine.inspect(valid).action == Action::Allow);

    // Undefined enum values must never fall through to an Allow decision.
    auto invalid_version = make_request(HttpVersion::Http11, headers);
    invalid_version.version = static_cast<HttpVersion>(0xFFU);
    const auto invalid_version_result = engine.inspect(invalid_version);
    CHECK(invalid_version_result.action == Action::Error);
    CHECK(invalid_version_result.reason == ReasonCode::UnknownProtocol);

    auto invalid_body_state = make_request(HttpVersion::Http11, headers);
    invalid_body_state.body = BodyView{{}, 0, static_cast<BodyState>(0xFFU)};
    const auto invalid_body_result = engine.inspect(invalid_body_state);
    CHECK(invalid_body_result.action == Action::Error);
    CHECK(invalid_body_result.reason == ReasonCode::InvalidBodyState);

    // HTTP/1.1 requires exactly one non-empty Host field, independently of
    // the caller's parser_validated flag.
    auto missing_host = make_request(HttpVersion::Http11);
    missing_host.headers = {};
    const auto missing_host_result = engine.inspect(missing_host);
    CHECK(missing_host_result.action == Action::Reject);
    CHECK(missing_host_result.reason == ReasonCode::MissingHost);

    const std::array<HeaderView, 1> empty_host{{{"host", "   "}}};
    auto empty_host_request = make_request(HttpVersion::Http11, empty_host);
    const auto empty_host_result = engine.inspect(empty_host_request);
    CHECK(empty_host_result.action == Action::Reject);
    CHECK(empty_host_result.reason == ReasonCode::InvalidHost);

    const std::string long_target(9000, 'a');
    valid.target = long_target;
    CHECK(engine.inspect(valid).action == Action::Reject);

    valid = make_request(HttpVersion::Http11, headers);
    valid.body = BodyView{"12345", 5, BodyState::Complete};
    CHECK(engine.inspect(valid).action == Action::Allow);
    valid.body = BodyView{"12345", 4, BodyState::Complete};
    CHECK(engine.inspect(valid).action == Action::Error);
    valid = make_request(HttpVersion::Http11, headers);
    valid.body = BodyView{{}, 10, BodyState::Streaming};
    CHECK(engine.inspect(valid).action == Action::Pending);

    const std::array<HeaderView, 1> bad_headers{{
        {"host", "ok\r\nInjected: yes"}}};
    valid = make_request(HttpVersion::Http11, bad_headers);
    CHECK(engine.inspect(valid).action == Action::Reject);

    const std::array<HeaderView, 1> uppercase_h2{{
        {"Host", "example.test"}}};
    auto h2 = make_request(HttpVersion::Http2, uppercase_h2);
    CHECK(engine.inspect(h2).action == Action::Reject);

    auto malformed_h2 = make_request(HttpVersion::Http2);
    malformed_h2.scheme = {};
    CHECK(engine.inspect(malformed_h2).reason == ReasonCode::MissingScheme);
    malformed_h2 = make_request(HttpVersion::Http2);
    malformed_h2.authority = {};
    CHECK(engine.inspect(malformed_h2).reason == ReasonCode::MissingAuthority);

    auto malformed_h3 = make_request(HttpVersion::Http3);
    malformed_h3.scheme = {};
    CHECK(engine.inspect(malformed_h3).reason == ReasonCode::MissingScheme);
    malformed_h3 = make_request(HttpVersion::Http3);
    malformed_h3.authority = {};
    CHECK(engine.inspect(malformed_h3).reason == ReasonCode::MissingAuthority);

    const std::string long_method(33, 'A');
    valid = make_request();
    valid.method = long_method;
    CHECK(engine.inspect(valid).action == Action::Reject);

    const std::string long_authority(1025, 'a');
    valid = make_request();
    valid.authority = long_authority;
    CHECK(engine.inspect(valid).action == Action::Reject);

    std::array<HeaderView, 65> too_many_headers{};
    valid = make_request(HttpVersion::Http11, too_many_headers);
    CHECK(engine.inspect(valid).action == Action::Reject);

    // Classic CONNECT over HTTP/2 has :authority but no :scheme or :path.
    auto connect = make_request(HttpVersion::Http2);
    connect.method = "CONNECT";
    connect.scheme = {};
    connect.authority = "example.test:443";
    connect.target = {};
    CHECK(engine.inspect(connect).action == Action::Allow);

    // Extended CONNECT retains :scheme, :authority, :path and :protocol.
    connect.scheme = "https";
    connect.target = "/chat";
    connect.protocol = "websocket";
    CHECK(engine.inspect(connect).action == Action::Allow);

    CHECK(!engine.add_module(std::make_shared<ThrowingModule>("late.module")));
    engine.shutdown();
}

void test_module_registry_and_failure_policy() {
    using namespace minishield::waf;
    const std::array<HeaderView, 1> headers{{{"host", "example.test"}}};
    const auto request = make_request(HttpVersion::Http11, headers);

    ModuleRegistry capped_registry;
    CHECK(!capped_registry.add(std::make_shared<DynamicIdModule>("bad/module")));
    for (std::size_t i = 0; i < hard_max_waf_modules; ++i) {
        CHECK(capped_registry.add(std::make_shared<DynamicIdModule>(
            "custom.module." + std::to_string(i))));
    }
    CHECK(capped_registry.modules().size() == hard_max_waf_modules);
    CHECK(!capped_registry.add(std::make_shared<DynamicIdModule>("overflow.module")));

    BuiltinWafEngine required_engine;
    CHECK(required_engine.add_module(
        std::make_shared<ThrowingModule>("required.test", true)));
    CHECK(!required_engine.add_module(
        std::make_shared<ThrowingModule>("required.test", true)));
    CHECK(required_engine.initialize());
    const auto required_result = required_engine.inspect(request);
    CHECK(required_result.action == Action::Error);
    CHECK(required_result.reason == ReasonCode::ModuleException);
    required_engine.shutdown();

    BuiltinWafEngine optional_engine;
    CHECK(optional_engine.add_module(
        std::make_shared<ThrowingModule>("optional.test", false)));
    CHECK(optional_engine.initialize());
    const auto optional_result = optional_engine.inspect(request);
    CHECK(optional_result.action == Action::Monitor);
    CHECK(optional_result.reason == ReasonCode::ModuleException);
    optional_engine.shutdown();

    BuiltinWafEngine deterministic_engine;
    CHECK(deterministic_engine.add_module(
        std::make_shared<FixedRejectModule>("zeta.test")));
    CHECK(deterministic_engine.add_module(
        std::make_shared<FixedRejectModule>("alpha.test")));
    CHECK(deterministic_engine.initialize());
    const auto deterministic = deterministic_engine.inspect(request);
    CHECK(deterministic.action == Action::Reject);
    CHECK(deterministic.module_id == "alpha.test");
    deterministic_engine.shutdown();
}

void test_audit_sink_records_metadata_only() {
    using namespace minishield::waf;
    const auto path = std::filesystem::temp_directory_path() /
                      "minishield-waf-audit-test.log";
    std::error_code ec;
    std::filesystem::remove(path, ec);

    {
        minishield::Shield shield;
        shield.log_to(path.string());
        CHECK(shield.protect());

        WafFirewall firewall;
        CHECK(firewall.set_audit_sink(
            std::make_shared<ShieldAuditSink>(shield)));
        CHECK(firewall.initialize());

        RequestView request = make_request();
        request.request_id = 4242;
        const std::string private_body = "waf-private-body-marker";
        request.body = BodyView{
            private_body, private_body.size(), BodyState::Complete
        };

        const auto decision = firewall.inspect(request);
        CHECK(decision.action == Action::Allow);
        CHECK(!firewall.set_audit_sink(nullptr));
        firewall.shutdown();
        shield.flush_logs();

        std::ifstream input(path, std::ios::binary);
        const std::string log_data(
            (std::istreambuf_iterator<char>(input)),
            std::istreambuf_iterator<char>());
        CHECK(log_data.find("\tWAF\t") != std::string::npos);
        CHECK(log_data.find("request_id=4242") != std::string::npos);
        CHECK(log_data.find("action=ALLOW") != std::string::npos);
        CHECK(log_data.find("module=builtin") != std::string::npos);
        CHECK(log_data.find(private_body) == std::string::npos);
    }

    std::filesystem::remove(path, ec);
}

void test_audit_failure_does_not_change_decision() {
    using namespace minishield::waf;
    WafFirewall firewall;
    CHECK(firewall.set_audit_sink(std::make_shared<ThrowingAuditSink>()));
    CHECK(firewall.initialize());

    const RequestView request = make_request();
    const auto decision = firewall.inspect(request);
    CHECK(decision.action == Action::Allow);
    CHECK(firewall.audit_failures() == 1);
    firewall.shutdown();
}

void test_custom_engine_and_fail_closed_lifecycle() {
    using namespace minishield::waf;
    const RequestView request = make_request();

    WafFirewall firewall;
    CHECK(firewall.inspect(request).action == Action::Error);
    CHECK(firewall.use_engine(std::make_unique<RejectingEngine>()));
    CHECK(firewall.initialize());
    CHECK(firewall.inspect(request).action == Action::Reject);
    CHECK(!firewall.use_engine(std::make_unique<RejectingEngine>()));
    firewall.shutdown();
    CHECK(firewall.inspect(request).action == Action::Error);

    WafFirewall invalid_firewall;
    CHECK(invalid_firewall.use_engine(std::make_unique<InvalidDecisionEngine>()));
    CHECK(invalid_firewall.initialize());
    const auto invalid = invalid_firewall.inspect(request);
    CHECK(invalid.action == Action::Error);
    CHECK(invalid.reason == ReasonCode::InvalidEngineDecision);
    invalid_firewall.shutdown();
}
} // namespace

int main() {
    test_protocol_adapters();
    test_builtin_waf_decisions();
    test_module_registry_and_failure_policy();
    test_custom_engine_and_fail_closed_lifecycle();
    test_audit_sink_records_metadata_only();
    test_audit_failure_does_not_change_decision();
    if (failures != 0) {
        std::cerr << "MiniShield WAF tests failed: " << failures << '\n';
        return 1;
    }
    std::cout << "MiniShield WAF tests passed\n";
    return 0;
}
