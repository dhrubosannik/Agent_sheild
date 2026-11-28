# Isolated Execution Gateway: Assessment and Design

**Verdict: yes, AgentShield needs a separate execution gateway before it is offered publicly as a security control for untrusted or compromised agents.** Without one it is a guardrail: effective against an agent that is tricked (prompt injection) into choosing harmful *arguments*, but not against code running inside the agent process. This is a design only; nothing here is implemented or deployed, and no unfinished gateway may be deployed as a production security service.

## 1. Current in-process SDK limitations
The SDK (`@shield.protect_tool`) runs in the agent's interpreter (details and the tests that prove each bypass: SDK_SECURITY_BOUNDARY.md).

| Limitation | Consequence |
|---|---|
| Code in the process can call `tool.__wrapped__` or the original function | Policy skipped |
| The policy object and evaluator can be mutated or monkeypatched | Policy weakened |
| Audit persistence failures are swallowed | Actions without records |
| The connection guard can be uninstalled; native code and subprocesses bypass it | Arbitrary network egress |
| Credentials for tools (SMTP, API keys) live in the agent environment | The agent can act directly, without any tool |
| Approval updates a record only | Nothing guarantees the approved payload is what runs |

## 2. Proposed architecture
```
 Agent runtime (untrusted)         Execution gateway (trusted)           AgentShield API (Render)
 ┌───────────────────────┐  mTLS / ┌───────────────────────────┐ HTTPS  ┌──────────────────────┐
 │ LLM + agent code      │ signed  │ 1 authenticate agent      │ ─────► │ /api/v1/evaluate     │
 │ NO tool credentials   │ request │ 2 replay check            │ ◄───── │ decision + audit     │
 │ NO direct egress      │ ──────► │ 3 evaluate (API)          │        │ approvals (reviewer) │
 │ thin client: sends    │ ◄────── │ 4 execute in sandbox      │        └──────────────────────┘
 │ {tool, args, nonce}   │ result  │ 5 audit execution status  │
 └───────────────────────┘         └──────────┬────────────────┘
                                              │ only path out
                                    ┌─────────▼──────────┐
                                    │ egress proxy /     │──► allow-listed destinations only
                                    │ firewall           │    (no metadata, no RFC1918, no loopback)
                                    └────────────────────┘
```

## 3. Tool execution boundary
- Tools run **in the gateway's sandbox** (a separate container or microVM per tool class, with a read-only filesystem, no shell, and CPU, memory and time limits). They never run in the agent process.
- The agent holds a **capability to request**, not to act: a thin client sends `{tool_name, arguments, request_id, nonce, timestamp}`.
- The gateway executes only on `ALLOW`, or on `REDACT` **using the redacted arguments returned by the API**.
- On `REQUIRE_APPROVAL` the request is parked. After a reviewer approves through the API, the gateway executes **exactly** the approved payload, checked against `payload_fingerprint`, once.
- Tool credentials (SMTP, third-party API keys) exist only in the gateway's secret store, scoped per tool.

## 4. Network egress restrictions
- The agent runtime has **no default route**: its only reachable address is the gateway (a network policy, or a VPC with no NAT).
- Gateway sandboxes egress only through an **allow-listing proxy or firewall**:
  - destinations from policy `approved_domains`;
  - DNS resolved by the proxy;
  - 169.254.0.0/16, RFC 1918, loopback, CGNAT and IPv6 ULA/link-local unroutable;
  - the cloud metadata endpoint blocked at the host level.
- This makes destination enforcement OS or network level. The in-process checks (`safe_network.py`) remain as defence in depth.

## 5. Authentication between gateway and backend
- **Gateway → backend:** a dedicated service identity, not a Firebase user session.
  - Option A: a Firebase custom token for a service account with a `role=GATEWAY` claim (requires a new role whose rights are limited to evaluate and execution-status reporting).
  - Option B (stronger): Google-signed OIDC ID tokens (Cloud Run service identity), or mTLS with a pinned client certificate, verified by the backend.
- The backend records the gateway identity **and** the agent identity (from the gateway's verified agent authentication) as `actor_uid`.
- **Agent → gateway:** a per-agent credential (an mTLS client certificate, or a short-lived signed JWT issued at agent start-up), never shared between agents, revocable individually.

## 6. Replay protection
- Every request carries `request_id` (UUID), `nonce`, `issued_at` and `agent_id`, and is signed by the agent credential.
- The gateway rejects:
  - `issued_at` older than 60 s or in the future (with clock-skew tolerance);
  - a `(agent_id, nonce)` pair already seen within the window (stored in Firestore with a create-only document ID, or in Redis with a TTL).
- Approval execution is **single-use**: the gateway marks the approval `EXECUTED` in a Firestore transaction (`APPROVED → EXECUTED` only). A second attempt fails the transaction.
- Responses are bound to `request_id`, so a recorded "ALLOW" cannot be replayed for different arguments: the evaluation covers the canonical payload fingerprint.

## 7. Audit integration
- The **gateway**, not the agent, writes the execution audit:
  - the API records the decision event (as today);
  - the gateway appends `EXECUTION_STATUS` transitions (`EXECUTED`, `FAILED`, `BLOCKED_AT_EGRESS`) linked by `related_event_id`, on the same append-only v2 chain.
- Egress proxy logs (allowed and denied connections) are exported to a log sink in the separately administered audit project.
- Signed checkpoints cover these records like any others (GCS_AUDIT_CHECKPOINT_SETUP.md).
- If audit persistence fails, the gateway **does not execute**. This is fail-closed, unlike the SDK's swallow-and-continue.

## 8. What changes in the existing code (future work)
| Area | Change |
|---|---|
| Backend | Add a `GATEWAY` role and service authentication; an `/api/v1/executions` endpoint for status reports; the `APPROVED → EXECUTED` transition; a replay-nonce store |
| SDK | A "remote" mode in which `protect_tool` sends requests to the gateway instead of executing locally |
| Infrastructure | Gateway service (Cloud Run or a container platform with network policies), egress proxy, per-agent credentials |
| Tests | Bypass tests that currently *pass* (SDK_SECURITY_BOUNDARY.md) must *fail* when the agent uses only the remote client |

## 9. Until the gateway exists
- Position AgentShield as a **guardrail and audit system**, not an isolation boundary.
- Run agents with least privilege: no cloud credentials in the agent environment, and network egress restricted at the platform level.
- Treat the SDK and the connection guard as defence in depth.
