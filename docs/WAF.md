# MiniShield WAF — v0.4.0 development foundation

## Scope

The WAF is an additive C++20 subsystem. The v0.3.2 Shield, rate-limiter,
logging, UI Bridge, and AIP headers and behavior remain in place.

This development foundation provides:

- A bounded, non-owning RequestView contract.
- HTTP/1.1, HTTP/2, and HTTP/3 adapter contracts for host-parsed requests.
- A configuration-time module registry, sealed before worker threads start.
- Deterministic policy aggregation.
- Built-in request-structure and regular-header validation.
- Required-module fail-closed behavior and explicit optional-module handling.
- Custom module registration/replacement and complete custom engine replacement.
- Standalone contract tests.

This is not yet a complete application firewall release. SQL injection, XSS,
path traversal, multipart/file upload, semantic JSON/XML inspection, and
resumable streaming-body inspection are not implemented in this foundation.
They must not be advertised as active protection until implemented and tested.

## Protocol boundary

MiniShield does not implement HTTP wire parsing, TCP, TLS, QUIC, HPACK, or QPACK.
The host HTTP stack parses framing and decodes compressed headers, enforces
transport/parser limits, then supplies the parsed request to the matching
adapter.

The adapters check the declared protocol, parser-validation flag, decoded
header availability, and stream metadata. They do not independently prove
that the host parser is correct. The host must set parser_validated only after
its own parser accepts the request. Never mark untrusted raw bytes as validated.

The built-in RequestGuard rejects unknown or unsupported HttpVersion enum values,
and rejects undefined BodyState values with Error; invalid enum states never
fall through to Allow. The built-in HeaderValidationModule independently
requires exactly one non-empty Host field for HTTP/1.1, even when
parser_validated is true. Missing or whitespace-only Host values are rejected.
The host parser remains responsible for complete request-target and authority
syntax validation.

For HTTP/2 and HTTP/3, pseudo-headers must be mapped to the dedicated RequestView
fields (method, scheme, authority, and target). The ordinary header array must
contain only regular fields. Host adapters remain responsible for protocol
semantics not represented by this foundation, including pseudo-header ordering,
duplicate pseudo-header rejection, framing consistency, and protocol-specific
connection/stream errors.

HTTP/2 client-initiated request stream IDs are nonzero odd stream IDs; even IDs
are server-initiated streams and are not accepted as inbound request streams.
HTTP/3 client-initiated bidirectional request stream IDs are 0, 4, 8, ...;
stream ID zero is valid. These checks are metadata sanity checks, not QUIC or
HTTP/2 wire-protocol implementations.

For ordinary HTTP/2 and HTTP/3 requests, RequestGuard also requires a
non-empty effective scheme and authority in the normalized RequestView.
For CONNECT, the host maps the :protocol pseudo-header to RequestView::protocol.
Classic HTTP/2/3 CONNECT carries :authority without :scheme or :path. Extended
CONNECT carries :protocol together with :scheme, :authority, and :path. HTTP/1.1
CONNECT continues to use a non-empty authority-form request target. The host
parser remains responsible for checking the negotiated extended-CONNECT setting
and all protocol-specific pseudo-header rules.

## Request lifetime and identity

RequestView and HeaderView use std::string_view and std::span. They do not own
request memory. The host must keep every referenced byte and header element
alive and immutable until inspect() returns. Modules must not retain views or
references after the call.

ClientIdentity is host-supplied metadata. stable_key may be used for policy
correlation only when the host has authenticated or otherwise validated that
identity. Never treat an arbitrary forwarded-IP header as an authenticated
client identity.

## Audit and legacy Logging integration

WAF audit is opt-in. WafFirewall accepts an IAuditSink before initialize().
The public ShieldAuditSink adapter forwards structured WAF events into the
existing Shield/EventLogger log file; it does not replace the existing
rate-limit or request-admission event format.

A WafAuditEvent contains request ID, protocol, action, risk, reason code, rule
ID, module ID, header count, and body byte count. It never contains raw request
body bytes or header values. The authenticated client key is included only
when the host marks ClientIdentity as authenticated. The host supplies request
IDs; MiniShield does not generate globally unique request identifiers.

The logger sanitizes and bounds client/module labels, writes a distinct WAF
record, and exposes write failures through the existing LoggingStatus counters.
The audit sink is invoked synchronously and may run concurrently from request
workers. Custom sinks must be thread-safe and must not retain event string_views.
If a sink throws, WafFirewall increments audit_failures() and preserves the
original WAF decision; audit failure never changes Allow, Monitor, Reject,
Pending, or Error into another action.

Example:

~~~cpp
#include <minishield/waf.hpp>
#include <memory>

int main() {
    minishield::Shield shield;
    shield.log_to("logs/minishield.log");
    if (!shield.protect()) return 1;

    minishield::waf::WafFirewall firewall;
    auto sink = std::make_shared<minishield::waf::ShieldAuditSink>(shield);
    if (!firewall.set_audit_sink(sink)) return 2;
    if (!firewall.initialize()) return 3;

    // Keep shield alive until firewall workers have stopped.
    // Each RequestView should carry a host-generated request_id.
    firewall.shutdown();
    return 0;
}
~~~

The Shield must outlive ShieldAuditSink and all request workers. Configure the
sink before initialize(); do not replace it while inspect() is running.

## Default limits

| Field | Default |
|---|---:|
| max_method_length | 32 bytes |
| max_scheme_length | 16 bytes |
| max_authority_length | 1024 bytes |
| max_protocol_length | 64 bytes |
| max_header_count | 64 |
| max_header_name_length | 256 bytes |
| max_header_value_length | 8192 bytes |
| max_total_header_bytes | 65536 bytes |
| max_target_length | 8192 bytes |
| max_body_bytes | 1048576 bytes |

The implementation hard-caps method length at 256 bytes, scheme at 64 bytes,
authority at 4096 bytes, protocol at 128 bytes, header count at the existing
MiniShield hard limit, target length at 64 KiB, and body size at 16 MiB. The
module registry is capped at 64 modules; module IDs are at most 128 ASCII
letters, digits, dots, underscores, or hyphens.

Limits are checked before deeper module work. Header and body byte counts refer
to the decoded representation supplied by the host. The host must separately
bound decompression, parser allocations, connection counts, concurrent streams,
and transport-level buffering before passing data to MiniShield.

## Decision semantics

| Action | Meaning | Host behavior |
|---|---|---|
| Allow | No blocking finding | Continue normal application processing |
| Monitor | Finding is observable but not blocking | Continue only under explicit monitor policy |
| Reject | Request is rejected by policy | Do not invoke application logic |
| Pending | Inspection is incomplete | Do not invoke application logic yet |
| Error | Required component or engine failed | Fail closed; do not invoke application logic |

Policy precedence is Error, Reject, Pending, Monitor, Allow. Risk is aggregated
independently. Equal-priority results are resolved by stable module ID and then
rule ID, not registration order.

The foundation returns Pending for a body marked Streaming. It does not yet
provide a resumable inspection session. The host must retain bounded request
state and must not reinterpret Pending as Allow. Do not dispatch application
logic before the required inspection result is final.

## Module contract

Implement IModule with:

- A stable, non-empty module ID whose storage outlives the module.
- required() returning true unless the module is intentionally optional.
- Bounded CPU and memory work in inspect(); the interface cannot preempt or sandbox native extension code.
- No retained RequestView, span, or string_view data after inspect() returns.
- No mutation of the global registry or policy during request inspection.
- Thread-safe immutable behavior after registration.

Register or replace modules only during configuration, before
initialize(). The registry accepts at most 64 modules and bounds module ID length. The registry is sealed during initialization and immutable while
workers run. A required module exception becomes Error. An optional module
exception becomes Monitor, never Allow. A module that explicitly returns Error
still causes Error regardless of whether it is optional.

## Engine replacement

WafFirewall uses BuiltinWafEngine by default. Applications may access
builtin_engine() before initialization to add or replace modules. Alternatively,
use_engine() accepts a user-supplied IWafEngine before initialization.

A custom engine replaces the built-in engine and policy. It therefore owns its
own parser trust boundary, validation, hard resource limits, decision semantics,
failure policy, and thread-safety. Custom engine decision module IDs must refer
to stable storage. Stop and join request workers before shutdown, engine
replacement, or firewall destruction. Configuration and lifecycle mutation
must not race with inspect().

## Example

~~~cpp
#include <minishield/waf.hpp>

int main() {
    namespace waf = minishield::waf;

    waf::WafFirewall firewall;
    auto* builtin = firewall.builtin_engine();
    if (!builtin) return 1;

    // Register optional/custom modules here, before initialize().
    if (!firewall.initialize()) return 2;

    // Adapt a request that has already been parsed and validated by the host.
    // Keep every backing string and header array alive through inspect().
    // The host must enforce every result other than Allow/approved Monitor.
    firewall.shutdown();
    return 0;
}
~~~

The example illustrates lifecycle only. Real request fields must be populated
from a trusted host parser. Fluent DSL is intentionally deferred until module,
policy, and lifecycle interfaces stabilize.

## Known limitations

- No HTTP wire parser, proxy, listener, TCP, TLS, QUIC, HPACK, or QPACK.
- No resumable streaming-body inspection.
- No SQLi, XSS, path traversal, multipart, file-upload, or semantic JSON/XML
  detector is enabled in this development foundation.
- No automatic HTTP response generation; the host maps decisions to its own
  framework's response/stream actions.
- Monitor behavior is a host policy choice and must be explicit.

 
## Trusted proxy management

```cpp
#include <minishield/waf.hpp>
namespace proxy = minishield::waf::proxy;

proxy::ProxyTrustManager trust;
if (!trust.add_trusted_proxy("10.20.0.0/16")) return 1;
if (!trust.add_trusted_proxy("2001:db8:feed::/48")) return 2;
if (!trust.set_forwarded_header_mode(proxy::ForwardedHeaderMode::XForwardedFor))
    return 3;
if (!trust.set_max_hops(8) || !trust.seal()) return 4;

// remote_address comes from the accepted socket's transport peer.
// forwarded_for and its count come from the host's parsed header collection.
const auto client = trust.resolve(remote_address, x_forwarded_for, xff_field_count);
if (!client) return 5; // Reject or fail closed.
const auto rate_limit_key = client.client.to_string();
```

ProxyTrustManager is a trust-boundary utility, not a network proxy. It does not
listen on ports, forward traffic, terminate TLS, or establish tunnels. The mode
is disabled by default. Configuration is bounded to 64 CIDR entries, 16
forwarded hops, and a 2048-byte forwarding field, and becomes immutable after
seal(). Wildcard `/0` trusted networks are rejected to avoid accidentally
trusting every possible peer; use explicit infrastructure CIDRs. IPv4 and IPv6 literals are parsed numerically; DNS names, ports, zone
identifiers, obfuscated values, and bracketed address literals are not accepted.

When the immediate peer is not trusted, the manager ignores the forwarding
field without parsing it and returns the transport peer. When it is trusted
and X-Forwarded-For mode is enabled, exactly one parsed field is required.
The chain is traversed from right to left, skipping only configured trusted
proxies and stopping at the first untrusted address. A malformed chain, duplicate
field, missing field, excessive size/hops, or chain containing only trusted
addresses returns an error; callers must not fall back to an untrusted forwarded
value. Configure only proxy CIDRs under your control; do not trust a broad
network merely because it is private.

The resolved address is provenance-checked network metadata, not an
authenticated user identity. Keep authentication state separate. Keep the
returned string alive while using it as a non-owning request/client key.

## HTTP message-framing checks

The regular-header validator rejects duplicate Host and Content-Length fields,
checks Host against the normalized request authority when both are supplied,
parses Content-Length as bounded decimal digits, and compares it with the
host-reported body length/state. Content-Length combined with Transfer-Encoding
is rejected. HTTP/1.1 accepts only a single chunked Transfer-Encoding value;
unsupported transfer codings are rejected. HTTP/2 and HTTP/3 accept TE only
when its value is trailers, and existing connection-specific-header checks
reject Transfer-Encoding.

These checks complement, but do not replace, the host HTTP parser. The host
must still reject ambiguous framing, enforce transfer-decoding limits, validate
request-target/authority equivalence, and map parser errors to non-Allow WAF
outcomes before dispatching application logic.
