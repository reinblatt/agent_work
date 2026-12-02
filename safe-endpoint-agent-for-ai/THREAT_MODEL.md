# Threat Model: Safe Endpoint Agent for AI

## Overview
This document threatens the complete flow of the Safe Endpoint Agent for AI system, from enrollment through job dispatch, execution, and result submission. Each threat is rated by severity (HIGH/MEDIUM/LOW) and likelihood (HIGH/MEDIUM/LOW), with mitigations described.

## Trust Assumptions
- The control plane is the central authority and is trusted to some degree
- TLS termination happens at the control plane reverse proxy
- Agents are running on trusted/controlled Linux hosts
- The underlying OS provides standard Linux security primitives (file permissions, SELinux, etc.)
- The Ed25519 key pairs (SHIRUDO and JOB_SIGNING) are generated securely and kept secret

## Threat Flow 1: Agent Enrollment

| Threat | Severity | Likelihood | Description | Mitigation |
|--------|----------|------------|-------------|------------|
| **T1: Token interception** | HIGH | MEDIUM | An attacker intercepts the enrollment token during transmission or stored in agent env. | - TLS encrypts all communication<br>- Tokens should have short TTL<br>- Use `ENV=production`/`STRICT_SECRETS=1` to reject lab defaults |
| **T2: Cross-env agent hijack** | HIGH | MEDIUM | An agent enrolled in one env (e.g., staging) is coerced into running jobs in another env (e.g., production). | - Enrollment validates token matches requested env<br>- `agent_id` validation prevents identity spoofing<br>- RBAC with per-agent role enforcement |
| **T3: Fake enrollment request** | MEDIUM | LOW | An attacker sends fake enrollment requests to the control plane. | - Rate limiting on `/agent/enroll` (120 req/min)<br>- CSRF protections not needed for stateless API<br>- Rate limiter state persists across restarts |
| **T4: Agent key exposure** | HIGH | HIGH | The agent's public key or token is exposed in logs or process memory. | - Never log tokens or keys<br>- Use file-permission-restricted env var delivery<br>- Hash tokens at rest with legacy plaintext fallback (strict mode hashes only) |

## Threat Flow 2: Job Dispatch

| Threat | Severity | Likelihood | Description | Mitigation |
|--------|----------|------------|-------------|------------|
| **T4: Job signing bypass** | HIGH | MEDIUM | Attacker forces dispatch of unsigned jobs by exploiting missing signature verification. | - `verify_job()` in agent executor Ed25519-verifies every dispatched job<br>- Lab default keys rejected at startup when `STRICT_SECRETS=1`<br>- Job signing key independent from Shirudo manifest key |
| **T5: Unauthorized job dispatch** | HIGH | MEDIUM | Attacker dispatches jobs using stolen agent credentials. | - Agent must present valid `X-Agent-Token` header<br>- Token binds agent to enrollment env<br>- Each job has `agent_id` bound to enrolled agent |
| **T6: Job mutation in transit** | MEDIUM | LOW | Attacker modifies job payload between control plane and agent. | - Ed25519 signature covers the entire job payload<br>- `job_payload()` removes `authorization` field before signing<br>- Agent verifies signature before execution |
| **T7: Approval gate bypass** | HIGH | MEDIUM | Mutating actions dispatched without proper approval. | - `awaiting_approval` status for mutating actions<br>- `approve_job()` requires `jobs.approve` RBAC permission<br>- AI-agent self-approval blocked (`independent_approval_required`)<br>- `requester_type` enforced via principal RBAC |

## Threat Flow 3: Job Execution

| Threat | Severity | Likelihood | Description | Mitigation |
|--------|----------|------------|-------------|------------|
| **T8: Unsigned job execution** | HIGH | MEDIUM | Agent executes a job that lacks a valid control-plane signature. | - Agent `executor.rs` calls `verify_job()` first<br>- If `!verify_job(job)`, refuses with `"invalid_job_signature"`<br>- Mutating actions refused entirely without valid signature |
| **T9: SSRF via target address** | HIGH | HIGH | Attacker injects malicious URL as target address in deploy/patch operations, causing outbound connections. | - `valid_hostname_or_ip()` rejects URLs with schemes (`http://`, `https://`, `file://`, `ftp://`)<br>- Rejects shell metacharacters (`;`, `|`, `&`, `$`, `` ` ``, `(`, `)`, `<`, `>`, `'` )<br>- Applied in `targets_register()` and agent `ssh_command` |
| **T10: Command injection via payload** | HIGH | HIGH | Attacker injects shell commands through job payload fields. | - All payload values validated via `safe_token()` (alphanumeric + `+.-_:`)<br>- `package_allowed()` checks against allowlist<br>- `safe_token()` validates package names<br>- RBAC restricts which tools callers can invoke |
| **T11: Agent privilege escalation** | HIGH | MEDIUM | Agent executes jobs with elevated privileges beyond what's intended. | - All agent tools run without `sudo`<br>- No tool gives raw shell access<br>- File read/write limited to allowlisted paths<br>- `rollback_patch` restricted to agent-owned state files only |
| **T12: Result forgery** | MEDIUM | MEDIUM | Agent reports false success/failure status. | - Audit logging records all job results<br>- Correlational IDs trace jobs end-to-end<br>- Control plane validates result statuses (`completed`, `success`, `failed`, `refused`, `rolled_back`, `ok`) |

## Threat Flow 4: Result Submission

| Threat | Severity | Likelihood | Description | Mitigation |
|--------|----------|------------|-------------|------------|
| **T13: Result replay** | MEDIUM | LOW | Attacker replays a previously captured successful result. | - Results include `job_id` and `agent_id`<br>- Control plane validates job status before accepting result<br>- Each result has a timestamp, single-use implied |
| **T14: Result tampering** | MEDIUM | LOW | Attacker tampers with the result JSON before submission. | - Result submitted over HTTPS<br>- Control plane validates result against known job status<br>- Audit log records original job result |

## Threat Flow 5: Approval Flow

| Threat | Severity | Likelihood | Description | Mitigation |
|--------|----------|------------|-------------|------------|
| **T14: AI-agent self-approval** | HIGH | MEDIUM | AI agent proposes and approves its own mutating action. | - `within_limit` RBAC check enforces `is_ai_agent` restriction<br>- `approve_job()` returns forbidden if `actor.requester_type == "ai_agent"`<br>- AI-agent cannot set `approved_by == requested_by` |
| **T15: Approval SoD violation** | HIGH | MEDIUM | Same user proposes and approves a mutating action (violation of separation of duties). | - `within_limit` RBAC checks `requester_type` and `approved_by` fields<br>- `within_limit` returns forbidden if `approved_by == requested_by` and `requester_type == "ai_agent"`<br>- Human approval required for all mutating actions |
| **T16: Stale approval** | LOW | LOW | An old approval is used for a new job. | - Approvals tied to specific `job_id`<br>- Approvals have limited window (enforced by DB schema and within_limit checks) |

## Threat Flow 6: SSH Deployment

| Threat | Severity | Likelihood | Description | Mitigation |
|--------|----------|------------|-------------|------------|
| **T17: SSH key theft** | HIGH | HIGH | Attacker steals the SSH private key used for agent deployment. | - SSH private key stored at restricted path (`/etc/safe-endpoint/agent_deploy`)`<br>- Key has limited scope (only agent deployment)<br>- Public key distributed to agent hosts<br>- `SSH_KEY` env var rotation supported |
| **T18: SSH known host spoofing** | MEDIUM | MEDIUM | Attacker tricks agent into connecting to a fake host via SSH. | - `valid_hostname_or_ip()` rejects suspicious hostnames<br>- `SSH_KNOWN_HOSTS` file validates host keys<br>- Strict host-key checking in production (`StrictHostKeyChecking=yes`)<br>- `accept-new` in staging |
| **T19: SSH command injection** | HIGH | HIGH | Attacker injects commands into the SSH session. | - Agent deployment uses base64-encoded binary transfer, not shell commands<br>- No arbitrary command execution via SSH<br>- Binary transferred and executed directly |

## Threat Flow 5: Database & Storage

| Threat | Severity | Likelihood | Description | Mitigation |
|--------|----------|------------|-------------|------------|
| **T17: Database tampering** | HIGH | MEDIUM | Attacker modifies DB records (jobs, agents, approvals). | - SQLite with `busy_timeout(10s)`<br>- All DB modifications go through validated API endpoints<br>- Rate limiting on DB-write endpoints<br>- Audit log records all modifications |
| **T14: Data leakage via logs** | MEDIUM | HIGH | Sensitive data (API keys, tokens, keys) logged to stdout/files. | - `security_headers` middleware never logs request bodies<br>- `request_log` writes only structured JSON to file<br>- No secrets in error messages<br>- `STRICT_SECRETS=1` rejects lab defaults |
| **T15: Backup restoration** | MEDIUM | LOW | Restoring from backup re-introduces old secrets/keys. | - Backup allowlist restricts which tables/columns can be restored<br>- Backup state tracked with schema version<br>- Post-restore re-keying recommended |

## Summary of Risk Ratings

| Risk | Severity | Likelihood | Overall | Priority |
|------|----------|------------|---------|----------|
| T1: Token interception | HIGH | MEDIUM | HIGH | P0 (mitigated by TLS + strict mode) |
| T2: Cross-env hijack | HIGH | MEDIUM | HIGH | P0 (mitigated by env validation + RBAC) |
| T4: Job signing bypass | HIGH | MEDIUM | HIGH | P0 (mitigated by `verify_job()`) |
| T8: Unsigned job execution | HIGH | MEDIUM | HIGH | P0 (mitigated by agent-side verification) |
| T9: SSRF via target address | HIGH | HIGH | **CRITICAL** | P0 (mitigated by `valid_hostname_or_ip()`) |
| T10: Command injection | HIGH | HIGH | **CRITICAL** | P0 (mitigated by `safe_token()` + allowlist) |
| T17: SSH key theft | HIGH | HIGH | **CRITICAL** | P0 (mitigated by key rotation + restrictions) |
| T14: AI-agent self-approval | HIGH | MEDIUM | HIGH | P0 (mitigated by RBAC principal enforcement) |
| T15: Approval SoD violation | HIGH | MEDIUM | HIGH | P0 (mitigated by RBAC principal enforcement) |

## Mitigation Effectiveness

The following mitigations provide defense-in-depth:

1. **TLS everywhere** - All traffic encrypted, prevents T1, T13, T15
2. **Ed25519 job signing** - Prevents T4, T8, T10
3. **`valid_hostname_or_ip()` allowlist** - Prevents T9, T17
4. **`safe_token()` validation** - Prevents T10
5. **RBAC principal enforcement** - Prevents T6, T14, T15
6. **Strict production validation** - Prevents T1, T2, T4 at startup
7. **Audit logging** - Enables forensic analysis of all flows
8. **Rate limiting** - Prevents brute-force and DoS
9. **File-based rate limit persistence** - Survives restarts
10. **No raw shell access** - Agents never expose raw shell to callers

## Recommended Additional Hardening

1. **Network policies** - Restrict outbound connections from agent hosts
2. **File integrity monitoring** - Monitor `certs/`, `/app/control-plane/data/` for changes
3. **Key rotation schedule** - Rotate Ed25519 keys quarterly
4. **Audit log retention** - Keep 90-day audit history
5. **Intrusion detection** - Monitor for unusual job submission patterns
6. **Network segmentation** - Isolate agent hosts from management networks

---

This threat model should be reviewed and updated periodically, especially when new features are added or the threat landscape changes.