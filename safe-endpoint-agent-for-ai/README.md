# Safe Endpoint Agent for AI - Rust MVP

A tiny, auditable root agent for Linux servers that lets AI agents (and humans) do real IT work through typed, permissioned actions, without ever handing out a raw shell.

All application source is Rust: control plane, agent, WASM console, certificate generator, and test runner. Docker Compose files are deployment configuration; `rust\verify.ps1` is only a launcher.

## Quick Start (Local Lab)

```powershell
.\rust\verify.ps1
```

This compiles the workspace in Docker, regenerates lab certificates with the Rust `certgen` binary, builds and starts the stack, then runs the Rust acceptance suite.

Open `https://localhost:9443` for the console and enter operator API key `operator-api-key-12345` when prompted. The browser will warn about the self-signed lab CA; accept it or import `certs\ca.crt` into your trust store.

## Workspace

| Crate | Purpose |
| --- | --- |
| `rust/crates/shared` | HMAC signing, verification, JSON/time helpers |
| `rust/crates/control-plane` | Axum HTTPS API, SQLite state, approvals, audit, NVD cache, static hosting |
| `rust/crates/agent` | Enrollment, heartbeat, job execution, patching, diagnosis, Shirudo simulation |
| `rust/crates/console` | Rust/WASM operations console |
| `rust/crates/certgen` | Local lab CA/server certificate generator |
| `rust/crates/test-runner` | Rust smoke/simple/e2e/UI acceptance runner |

## Certificates

```powershell
docker run --rm -v "${PWD}:/work" -w /work/rust rust:1.97-slim cargo run --release --locked -p safe-endpoint-certgen -- /work/certs
```

The generator writes `certs\ca.key`, `certs\ca.crt`, `certs\server.key`, and `certs\server.crt`. Server SANs include `localhost`, `controlplane`, and `127.0.0.1`.

## Security

- **TLS**: control plane serves HTTPS on host `9443` using `certs\server.crt`, signed by the local lab CA in `certs\ca.crt`.
- **Operator auth**: `/mcp/*`, `/jobs`, `/agents`, `/audit/log`, `/assets`, `/vulnerabilities`, `/patches`, and approval endpoints require `X-API-Key`. Constant-time comparison prevents timing attacks.
- **RBAC (optional)**: set `REQUIRE_RBAC=1` to require permissions on protected routes. `X-API-Key` is the bootstrap principal; issued keys use `X-API-Token` or `Authorization: Bearer ...` and combine token scopes with database role permissions.
- **Agent auth**: enrollment returns a per-agent token; heartbeat, job fetch, and result submission must send `X-Agent-Token`.
- **Job signing**: dispatched jobs are Ed25519-signed using `JOB_SIGNING_PRIVATE_KEY`; agents verify with `JOB_SIGNING_PUBLIC_KEY`. The lab default keys (`9d61b...` / `d75a...`) are rejected at control-plane startup when `STRICT_SECRETS=1` or `ENV=production`. Job signing and manifest signing use independent key material so they can be rotated separately.
- **Least exposure**: `/agents` reports agent metadata only; agent tokens are never returned by the API.
- **Actor attribution**: `/mcp/call` carries caller metadata; audit records human requester, AI agent requester, on-behalf-of human, approver, agent, action, result.
- **Approval gate**: read-only calls run without separate approval; mutating calls require explicit human approval.
- **Strict production validation**: set `ENV=production` or `STRICT_SECRETS=1` to enable mandatory checks. The control plane will refuse to start with lab defaults for API keys, signing keys, enrollment tokens, and SSH configuration.

## Actions

| Action | Description | Approval |
| --- | --- | --- |
| `diagnose_host` | Read-only evidence collection: services, resources, recent changes | None |
| `fetch_file` | Read a single file from the host | None |
| `assess_vulnerabilities` | NVD/CPE-based CVE findings for an asset | None |
| `patch_host` | Real apt upgrade of a versioned lab package with verified version rollback | Explicit human |
| `restart_service` | Restart a single named service (allowlist only) | Explicit human |
| `apply_patch` | Apply a patch from the curated catalog | Explicit human |
| `rollback_patch` | Roll back an applied patch | Explicit human |
| `shirudo_status` | Read simulated Shirudo enforcement state and loaded upatches | None |
| `deploy_upatch` | Deploy a signed Shirudo upatch to a target | Explicit human |
| `attest_upatch` | Read simulated TPM-signed upatch evidence | None |
| `deploy_agent` | Generate or execute a remote agent install over SSH | `deployments.write` |
| `list_users` | List RBAC users and permissions | `users.read` |
| `create_backup` | Create a point-in-time JSON backup | `users.write` |

## RBAC, operations, and VM deployment

- Default roles: `admin` (all permissions), `operator`, `viewer`, and `ai_agent`.
- Management endpoints:
  - `GET/POST /users` - list or create users.
  - `GET/POST /users/keys` - list or create scoped API tokens.
  - `POST /users/keys/<key_id>` - revoke a token.
  - `GET /roles`, `GET /organizations` - RBAC metadata.
- Operations endpoints:
  - `GET /health/ready` - readiness probe.
  - `GET /metrics` - Prometheus-style counters and gauges.
  - `POST /backup` - write a JSON state dump to `BACKUP_DIR`.
  - `POST /restore` - restore state from a validated backup filename.
- VM deployment endpoints:
  - `GET/POST /deployments/targets` - list or register SSH targets.
  - `POST /deployments/targets/<target_id>/deploy` - install the agent remotely or produce a dry-run script.
  - `GET /deployments`, `GET /deployments/<deployment_id>` - deployment history and status.
- Agent CLI:
  - `safe-endpoint-agent install-script --token <token> --agent-id <id> --out <dir>` - generate an install script locally.
  - `safe-endpoint-agent deploy <address> --token <token> --dry-run` - generate or execute an SSH install.
- On repeated control-plane failures the agent reapplies enrollment, rebuilds inventory, and resumes with exponential backoff.

## Configuration

- Non-secret settings can be supplied with a JSON file via `CONFIG_FILE`; environment variables are applied first and unrecognized keys are ignored.
- Secrets (`CONTROL_PLANE_API_KEY`, enrollment tokens, NVD/SHIRUDO keys) should come from the environment or a secret manager, not the JSON config file.
- Relevant environment variables: `REQUIRE_RBAC`, `REQUIRE_API_KEY`, `BOOTSTRAP_USER_ID`, `BACKUP_DIR`, `CONTROL_PLANE_TLS`, `TLS_CERT`, `TLS_KEY`, `CONFIG_FILE`, `ENV`, `STRICT_SECRETS`, `ALLOW_REMOTE_DEPLOY`, `AGENT_BINARY_PATH`, `AGENT_ARTIFACT_URL`, `AGENT_CA_BUNDLE`, `AGENT_ID`, `AGENT_TOKEN`, `AGENT_ROLE`, `SSH_USER`, `SSH_PASSWORD`, `SSH_KEY`, `SSH_KNOWN_HOSTS`, `SSH_TIMEOUT_S`, `JOB_SIGNING_PRIVATE_KEY`, `JOB_SIGNING_PUBLIC_KEY`.
+ Relevant environment variables: `REQUIRE_RBAC`, `REQUIRE_API_KEY`, `BOOTSTRAP_USER_ID`, `BACKUP_DIR`, `CONTROL_PLANE_TLS`, `TLS_CERT`, `TLS_KEY`, `CONFIG_FILE`, `ENV`, `STRICT_SECRETS`, `ALLOW_REMOTE_DEPLOY`, `AGENT_BINARY_PATH`, `AGENT_ARTIFACT_URL`, `AGENT_CA_BUNDLE`, `AGENT_ID`, `AGENT_TOKEN`, `AGENT_ROLE`, `SSH_USER`, `SSH_KEY`, `SSH_KNOWN_HOSTS`, `SSH_TIMEOUT_S`, `JOB_SIGNING_PRIVATE_KEY`, `JOB_SIGNING_PUBLIC_KEY`, `NVD_API_KEY`, `NVD_CACHE_FILE`, `NVD_CACHE_TTL_S`, `NVD_DISABLED`, `SHIRUDO_ED25519_PRIVATE_KEY`, `SHIRUDO_ED25519_PUBLIC_KEY`.

## Policy

- **Read-only**: `diagnose_host`, `fetch_file`, `assess_vulnerabilities`, `shirudo_status`, and `attest_upatch` need no separate approval.
- **Mutating**: `patch_host`, `restart_service`, `apply_patch`, `rollback_patch`, and `deploy_upatch` require explicit human approval in staging, production, and rollback roles.
- **Rollback host**: injected health-check failure forces package/state rollback under the same approval rule.
- **Diagnose**: allowed for any enrolled host.
- **Restart service**: allowed for an allowlist of services only.

## Vulnerability management and AI integrations

- **Vulnerability data**: NVD supplies CVEs and severity, matched to assets by CPE/package inventory. The curated local patch catalog supplies patch availability, hot-patch availability, and reboot-required metadata.
- **AI access**: AI agents use HTTP MCP-style endpoints to assess and propose actions; mutating calls wait for explicit human approval. Human and AI callers are attributed.
- **Endpoint surface**:
  - `GET /mcp/tools` - list typed tools.
  - `POST /mcp/call` - call a tool with actor metadata.
  - `GET /assets` - enrolled assets and inventory.
  - `GET /assets/<agent_id>/vulnerabilities` - findings for one asset.
  - `GET /vulnerabilities` - findings across assets.
  - `GET /patches` - curated patch catalog.
  - `POST /vulnerabilities/refresh` - refresh NVD-backed findings; offline cache/seed fallback.
  - `GET /shirudo/upatches` - signed upatch catalog.
  - `GET /shirudo/status` - simulated enforcement state and loaded upatches.
  - `GET /shirudo/attestation/<agent_id>` - simulated TPM evidence.
- **Lab**: Docker simulates hosts; NVD calls are cache-backed with a seed fallback so the lab works offline.

## Shirudo-style signed upatch adapter (POC)

- The lab simulates a Shirudo-style eBPF runtime guard without a real kernel module or TPM: signed upatch manifests, signature verification on the agent, simulated loaded/enforced state, and deterministic PCR-style attestation evidence.
- The control plane signs manifests with `SHIRUDO_SIGNING_KEY`; all containers default to `shirudo-lab-key-12345`.
- `deploy_upatch` is approval-gated. The control plane replaces caller-supplied manifests with the signed catalog copy before queuing work.
- Production needs a patched/signed-loader ABI, real eBPF enforcement, real measured boot or TPM 2.0 quotes, remote attestation verification, and key management.

## Lab Environment

| Role | Container | Purpose |
| --- | --- | --- |
| Control plane | `controlplane` | HTTPS API, SQLite state, approvals, audit |
| Ubuntu staging agent | `agent-linux` | Approval-gated real patching |
| Ubuntu production agent | `agent-prod` | Approval-gated patching |
| Ubuntu rollback agent | `agent-rollback` | Injected failure and rollback verification |
| Rust test runner | `test-runner` | On-demand acceptance suite |

`patch_host` upgrades `safe-endpoint-lab-patch` from `1.0` to `2.0` using `apt-get`. On failed health checks it reinstalls `1.0` and verifies the installed version before reporting rollback completion.

Enrollment token map:

| Token | Environment | Role |
| --- | --- | --- |
| `test-token-12345` | staging | staging |
| `staging-token-12345` | staging | staging |
| `prod-token-12345` | production | production |
| `rollback-token-12345` | staging | rollback |

## Open Questions

- Which buyer feels this pain most: MSPs, platform teams, or security teams?
- Open-source the core agent for trust, and charge for the control plane?
- How much autonomy do customers actually want to give agents in production?
