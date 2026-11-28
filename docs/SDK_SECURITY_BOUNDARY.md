# SDK Security Boundary (Phase 13.3 §4)

**Summary.** The AgentShield Python SDK runs **inside the agent's own process**. It is a **guardrail for cooperative or confused agents**, such as a model steered by prompt injection into calling a tool with bad arguments. It is **not an isolation boundary** against code that controls that process. AgentShield does not claim complete runtime isolation.

## How the SDK enforces
`@shield.protect_tool(...)` wraps a Python function. On each call the wrapper:
1. normalises the arguments;
2. evaluates them against the policy (destinations, protected data, injection heuristics, rules);
3. then executes, redacts and executes, holds for approval, or blocks;
4. records an audit event.

The tool only runs if the wrapper decides it should.

## Why direct calls bypass it
Everything above happens in the same interpreter as the agent. Code that can run arbitrary Python in that interpreter can:

| Bypass | Example | Asserted by |
|---|---|---|
| Call the original function | `tool.__wrapped__(...)` (set by `functools.wraps`), or keep a reference taken before decoration | `test_limitation_unwrapped_function_is_reachable` |
| Change the policy | `shield.policy.approved_domains.append("evil.net")`, `rules.clear()` | `test_limitation_policy_object_can_be_mutated_in_process` |
| Replace the evaluator | `shield.evaluate_tool_call = always_allow` | `test_limitation_evaluator_can_be_monkeypatched` |
| Run without an audit trail | Audit persistence errors are swallowed so tools keep working | `test_limitation_audit_persistence_failure_does_not_stop_execution` |
| Undo connection checks | `uninstall_connection_guard()`, or use a client that was never guarded | see DESTINATION_ENFORCEMENT_REPORT.md |
| Skip the tool entirely | Import `smtplib`/`requests`/`subprocess` and act directly | n/a |

These tests in `sdk/tests/test_sdk_boundary.py` deliberately **pass when the bypass works**. They document the limitation, so it cannot silently be described as fixed.

## What AgentShield actually protects
- **Tool calls made through wrapped tools by an agent that is not running adversarial code.** This is the core prompt-injection case: the model is tricked into choosing harmful *arguments*, and the wrapper evaluates those arguments deterministically before anything executes.
- **Destination safety at connection time** for HTTP made through the shield's clients, or for Python sockets with the connection guard installed. This covers DNS rebinding and redirects.
- **Protected-data handling:** block, redact before execution, or require human approval.
- **Accountability:**
  - an append-only, hash-chained audit log;
  - signed checkpoints that make later rewrites detectable;
  - backend-enforced roles and approval decisions;
  - Firestore rules that deny client writes.
- **The backend API (`/api/v1/evaluate`, approvals, events)** is a real trust boundary. It runs in a separate process and enforces authentication and roles regardless of the caller.

## What remains outside the boundary
- Adversarial or compromised code executing inside the agent process (all bypasses above).
- Network or file access that does not go through wrapped tools or guarded clients.
- Native extensions and subprocesses (see the destination report).
- Encoded or split secrets, and destinations computed inside a tool from innocuous-looking arguments.
- Whether an **APPROVED** request is later executed. Approval updates the record; it does not run or unblock the tool.

## Toward an isolated execution gateway (future work, not implemented)
For enforcement that holds against a hostile agent, the agent must not hold the capability to act. A design:

1. **Separate tool runner.** Tools execute in a separate service, container or sandbox that the agent cannot modify. The agent sends tool *requests* (name plus arguments) over an authenticated channel; it has no direct network egress, credentials or tool code.
2. **Gateway evaluation.** The runner calls the AgentShield backend (`/api/v1/evaluate`) for every request and executes only on ALLOW or REDACT (using the redacted arguments). On REQUIRE_APPROVAL it parks the request until a reviewer approves through the API, then executes exactly the approved payload (bound by `payload_fingerprint`).
3. **Credentials live only in the runner** (email or API keys), scoped per tool.
4. **Network egress from the runner** goes through an allowlisting egress proxy or firewall, with metadata and private ranges unroutable. That makes destination enforcement OS-level rather than in-process.
5. **Audit written by the gateway**, not the agent, so the agent cannot skip or forge records. Signed checkpoints are exported to a retention-locked bucket under separate administration.
6. **Agent identity:** each agent gets its own credential (for example a service account or mTLS), and the gateway records it as `actor_uid`.

Until such a gateway exists, deployments should run agents with least privilege (no cloud credentials in the agent environment, egress restricted at the network layer) and treat the SDK as defence in depth.
