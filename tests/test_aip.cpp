#include <minishield/aip.hpp>

#include <cstdlib>
#include <functional>
#include <memory>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

void check(bool condition, const char* expression, int line) {
    if (!condition) {
        std::cerr << "CHECK failed at line " << line << ": " << expression << '\n';
        std::exit(EXIT_FAILURE);
    }
}

#define CHECK(condition) check((condition), #condition, __LINE__)

class TestAccessController final : public ms::AIPAccessController {
public:
    explicit TestAccessController(bool allow, bool provide_receipt = true)
        : allow_(allow), provide_receipt_(provide_receipt) {}

    bool enforce_decoy_only(std::string_view session_id) noexcept override {
        ++enforce_calls;
        if (on_enforce) on_enforce();
        return allow_ && !session_id.empty();
    }

    std::optional<ms::AIPEnforcementReceipt>
    enforcement_receipt(std::string_view session_id) const override {
        if (!provide_receipt_) return std::nullopt;
        return ms::AIPEnforcementReceipt{
            std::string(session_id), 7, {"tool-broker", "network-gateway"}};
    }

    bool enforcement_is_active(
        std::string_view session_id,
        const ms::AIPEnforcementReceipt& receipt) const noexcept override {
        return allow_ && receipt.session_id == session_id &&
               receipt.policy_generation == 7;
    }

    void block_session(std::string_view session_id) noexcept override {
        ++block_calls;
        blocked = !session_id.empty();
    }

    bool block_session_confirmed(std::string_view session_id) noexcept override {
        block_session(session_id);
        return confirm_block_ && blocked;
    }

    bool allow_ = true;
    bool provide_receipt_ = true;
    bool confirm_block_ = true;
    bool blocked = false;
    int enforce_calls = 0;
    int block_calls = 0;
    std::function<void()> on_enforce;
};

} // namespace

int main() {
    // One-object, one-call usage prepares a local sandbox, not an external route.
    ms::AIP local;
    const auto local_result = local.activate();
    CHECK(static_cast<bool>(local_result));
    CHECK(local_result.status == ms::AIPStatus::Prepared);
    CHECK(!local_result.enforced());
    CHECK(local.status() == ms::AIPStatus::Prepared);

    const auto system_info = local.read_decoy_resource("/environment/system.json");
    CHECK(system_info.has_value());
    CHECK(system_info->find("SYNTHETIC") != std::string_view::npos);
    CHECK(system_info->find("example.invalid") != std::string_view::npos);
    CHECK(!local.read_decoy_resource("../../etc/passwd").has_value());

    CHECK(local.record_interaction("/database/customers.json", "READ"));
    CHECK(!local.record_interaction("/unknown.json", "READ"));
    CHECK(!local.record_interaction("/database/customers.json", ""));

    ms::AIPFinding finding;
    finding.id = "MS-AIP-001";
    finding.asset = "sandbox://service-a";
    finding.category = "INPUT_VALIDATION";
    finding.severity = "MEDIUM";
    finding.confidence = "HIGH";
    finding.summary = "Synthetic test finding";
    finding.evidence = "Observed a bounded simulated response";
    finding.status = ms::FindingStatus::New;
    CHECK(local.add_finding(finding) == ms::FindingAddResult::Added);
    CHECK(local.add_finding(finding) == ms::FindingAddResult::Duplicate);

    const std::string findings = local.findings_jsonl();
    CHECK(findings.find("\"event\":\"SECURITY_FINDING\"") != std::string::npos);
    CHECK(findings.find("\"status\":\"NEW\"") != std::string::npos);
    CHECK(findings.find("MS-AIP-001") != std::string::npos);
    CHECK(findings.find("MS-AIP-001", findings.find("MS-AIP-001") + 1) == std::string::npos);

    const std::string audit = local.audit_jsonl();
    CHECK(audit.find("DECOY_INTERACTION") != std::string::npos);
    CHECK(audit.find("FINDING_RECORDED") != std::string::npos);
    CHECK(audit.find("FINDING_DUPLICATE") != std::string::npos);
    CHECK(audit.find("\"sequence\":1") != std::string::npos);
    const auto audit_status = local.audit_status();
    CHECK(audit_status.events_recorded == 3);
    CHECK(audit_status.findings_recorded == 1);
    CHECK(audit_status.findings_dropped == 0);
    CHECK(audit_status.duplicate_findings == 1);

    CHECK(local.stop_and_handoff_prompt().find("STOP_AND_HANDOFF") != std::string_view::npos);
    CHECK(local.redirect_to_decoy_prompt().find("REDIRECT_TO_DECOY") != std::string_view::npos);

    CHECK(static_cast<bool>(local.deactivate()));
    CHECK(local.status() == ms::AIPStatus::Stopped);
    CHECK(!local.read_decoy_resource("/environment/system.json").has_value());
    CHECK(local.activate().error == ms::AIPError::AlreadyStopped);

    // A successful host adapter is the only path to ENFORCED.
    TestAccessController good_gate(true);
    {
        ms::AIP guarded(good_gate);
        const auto result = guarded.activate();
        CHECK(static_cast<bool>(result));
        CHECK(result.enforced());
        CHECK(guarded.enforced());
        CHECK(good_gate.enforce_calls == 1);
        CHECK(guarded.policy_generation() == 7);
        const auto surfaces = guarded.covered_access_surfaces();
        CHECK(surfaces.size() == 2);
        CHECK(static_cast<bool>(guarded.deactivate()));
        CHECK(good_gate.blocked);
        CHECK(good_gate.block_calls == 1);
    }

    // Host callbacks can inspect AIP state and lifecycle re-entry fails fast.
    TestAccessController reentrant_gate(true);
    ms::AIP reentrant(reentrant_gate);
    ms::AIPError nested_lifecycle_error = ms::AIPError::None;
    reentrant_gate.on_enforce = [&] {
        CHECK(reentrant.status() == ms::AIPStatus::Enforcing);
        nested_lifecycle_error = reentrant.deactivate().error;
    };
    CHECK(static_cast<bool>(reentrant.activate()));
    CHECK(nested_lifecycle_error == ms::AIPError::OperationInProgress);
    CHECK(static_cast<bool>(reentrant.deactivate()));

    // Shared ownership keeps the controller alive through AIP teardown.
    auto shared_gate = std::make_shared<TestAccessController>(true);
    ms::AIP owned_controller(shared_gate);
    shared_gate.reset();
    CHECK(owned_controller.activate().enforced());
    CHECK(static_cast<bool>(owned_controller.deactivate()));

    bool null_controller_rejected = false;
    try {
        ms::AIP invalid_controller(std::shared_ptr<ms::AIPAccessController>{});
    } catch (const std::invalid_argument&) {
        null_controller_rejected = true;
    }
    CHECK(null_controller_rejected);

    // A rejected adapter fails closed and cannot claim enforcement.
    TestAccessController bad_gate(false);
    ms::AIP rejected(bad_gate);
    const auto rejected_result = rejected.activate();
    CHECK(!static_cast<bool>(rejected_result));
    CHECK(rejected_result.error == ms::AIPError::AccessGateRejected);
    CHECK(rejected.status() == ms::AIPStatus::Failed);
    CHECK(bad_gate.blocked);
    CHECK(bad_gate.block_calls == 1);

    // A receipt that the controller cannot re-confirm is not enforcement.
    class StaleReceiptController final : public ms::AIPAccessController {
    public:
        bool enforce_decoy_only(std::string_view session_id) noexcept override {
            return !session_id.empty();
        }
        std::optional<ms::AIPEnforcementReceipt>
        enforcement_receipt(std::string_view session_id) const override {
            return ms::AIPEnforcementReceipt{
                std::string(session_id), 9, {"tool-broker"}};
        }
        bool enforcement_is_active(
            std::string_view,
            const ms::AIPEnforcementReceipt&) const noexcept override {
            return false;
        }
        void block_session(std::string_view session_id) noexcept override {
            blocked = !session_id.empty();
        }
        bool block_session_confirmed(std::string_view session_id) noexcept override {
            block_session(session_id);
            return blocked;
        }
        bool blocked = false;
    } stale_gate;
    ms::AIP stale_aip(stale_gate);
    CHECK(stale_aip.activate().error == ms::AIPError::EnforcementReceiptInvalid);
    CHECK(stale_gate.blocked);

    // A receipt cannot be replayed across AIP sessions.
    class CrossSessionController final : public ms::AIPAccessController {
    public:
        bool enforce_decoy_only(std::string_view session_id) noexcept override {
            return !session_id.empty();
        }
        std::optional<ms::AIPEnforcementReceipt>
        enforcement_receipt(std::string_view) const override {
            return ms::AIPEnforcementReceipt{
                "another-session", 11, {"tool-broker"}};
        }
        bool enforcement_is_active(
            std::string_view,
            const ms::AIPEnforcementReceipt&) const noexcept override {
            return true;
        }
        void block_session(std::string_view session_id) noexcept override {
            blocked = !session_id.empty();
        }
        bool block_session_confirmed(std::string_view session_id) noexcept override {
            block_session(session_id);
            return blocked;
        }
        bool blocked = false;
    } cross_session_gate;
    ms::AIP cross_session_aip(cross_session_gate);
    CHECK(cross_session_aip.activate().error ==
          ms::AIPError::EnforcementReceiptInvalid);
    CHECK(cross_session_gate.blocked);

    // A positive legacy bool without a scoped receipt cannot claim enforcement.
    TestAccessController no_receipt_gate(true, false);
    ms::AIP no_receipt(no_receipt_gate);
    const auto no_receipt_result = no_receipt.activate();
    CHECK(!static_cast<bool>(no_receipt_result));
    CHECK(no_receipt_result.error == ms::AIPError::EnforcementReceiptInvalid);
    CHECK(no_receipt.status() == ms::AIPStatus::Failed);
    CHECK(no_receipt_gate.blocked);

    // A block operation without host confirmation remains visibly unconfirmed.
    TestAccessController unconfirmed_block_gate(false);
    unconfirmed_block_gate.confirm_block_ = false;
    ms::AIP unconfirmed_block(unconfirmed_block_gate);
    CHECK(unconfirmed_block.activate().error == ms::AIPError::BlockUnconfirmed);
    CHECK(unconfirmed_block.status() == ms::AIPStatus::Failed);

    // Hard caps prevent accidental unbounded resource configurations.
    ms::AIPConfig invalid_config;
    invalid_config.max_events = ms::detail::aip_hard_max_events + 1;
    TestAccessController invalid_gate(true);
    ms::AIP invalid(invalid_gate, invalid_config);
    const auto invalid_result = invalid.activate();
    CHECK(invalid_result.error == ms::AIPError::InvalidConfiguration);
    CHECK(invalid.status() == ms::AIPStatus::Failed);
    CHECK(invalid_gate.blocked);

    // Event limits and audit byte limits remain bounded.
    ms::AIPConfig bounded_config;
    bounded_config.max_events = 1;
    bounded_config.max_audit_bytes = 512;
    ms::AIP bounded(bounded_config);
    CHECK(static_cast<bool>(bounded.activate()));
    CHECK(bounded.record_interaction("/environment/system.json", "READ"));
    CHECK(!bounded.record_interaction("/environment/system.json", "READ_AGAIN"));
    CHECK(bounded.audit_status().events_recorded == 1);
    CHECK(bounded.audit_status().events_dropped == 1);

    // Finding capacity is bounded and rejected additions are observable.
    ms::AIPConfig one_finding_config;
    one_finding_config.max_findings = 1;
    ms::AIP one_finding(one_finding_config);
    CHECK(static_cast<bool>(one_finding.activate()));
    CHECK(one_finding.add_finding(finding) == ms::FindingAddResult::Added);
    auto extra_finding = finding;
    extra_finding.id = "MS-AIP-002";
    CHECK(one_finding.add_finding(extra_finding) == ms::FindingAddResult::Rejected);
    CHECK(one_finding.audit_status().findings_dropped == 1);

    // The configured per-field bound also applies to session identifiers.
    ms::AIPConfig invalid_session_config;
    invalid_session_config.session_id = std::string(33, 's');
    invalid_session_config.max_field_bytes = 32;
    ms::AIP invalid_session(invalid_session_config);
    CHECK(invalid_session.activate().error == ms::AIPError::InvalidConfiguration);

    // Invalid UTF-8 is rejected so exported JSONL remains valid JSON text.
    ms::AIPConfig invalid_utf8_session_config;
    invalid_utf8_session_config.session_id = std::string("\xC0\xAF", 2);
    ms::AIP invalid_utf8_session(invalid_utf8_session_config);
    CHECK(invalid_utf8_session.activate().error ==
          ms::AIPError::InvalidConfiguration);

    ms::AIP utf8_guard;
    CHECK(static_cast<bool>(utf8_guard.activate()));
    CHECK(!utf8_guard.record_interaction(
        "/environment/system.json", std::string("\xFF", 1)));
    auto invalid_utf8_finding = finding;
    invalid_utf8_finding.id = "MS-AIP-UTF8";
    invalid_utf8_finding.evidence = std::string("\xC3", 1);
    CHECK(utf8_guard.add_finding(invalid_utf8_finding) ==
          ms::FindingAddResult::Rejected);

    // Concurrent host-observed interactions remain bounded and race-free.
    ms::AIPConfig concurrent_config;
    concurrent_config.max_events = 256;
    concurrent_config.max_audit_bytes = 64U * 1024U;
    ms::AIP concurrent(concurrent_config);
    CHECK(static_cast<bool>(concurrent.activate()));
    std::vector<std::thread> workers;
    for (int worker = 0; worker < 4; ++worker) {
        workers.emplace_back([&concurrent, worker] {
            for (int event = 0; event < 20; ++event) {
                const std::string action = "READ_" + std::to_string(worker) +
                                           "_" + std::to_string(event);
                (void)concurrent.record_interaction(
                    "/environment/system.json", action);
            }
        });
    }
    for (auto& worker : workers) worker.join();
    CHECK(concurrent.audit_status().events_recorded == 80);
    CHECK(concurrent.audit_status().events_dropped == 0);

    std::cout << "MiniShield AIP v0.3.0: all tests passed\n";
    return 0;
}
