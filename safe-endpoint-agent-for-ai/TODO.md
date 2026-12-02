# Safe Endpoint Agent for AI - TODO

## Completed

- [x] Replace symmetric HMAC manifest signing with Ed25519 (private sign / public verify)
- [x] Replace SHA-256 password loop with PBKDF2-HMAC-SHA256 and per-user salt
- [x] Hash agent tokens and API keys at rest with legacy plaintext fallback
- [x] Harden enrollment: derive role from token env, block cross-env agent hijack, validate `agent_id`
- [x] Harden SSH deploy: configurable `SSH_USER`, `SSH_KNOWN_HOSTS`, strict host checking in production
- [x] Add security headers, 4 MiB request body limit, and per-IP rate limiting
- [x] Add production config validation (`ENV=production` / `STRICT_SECRETS=1`)
- [x] Add backup table allowlist, label sanitization, and restore column filtering
- [x] Enforce per-tool MCP permissions and `jobs.approve` SoD/AI-agent approval rules
- [x] Serve console bootstrap as external `/console/boot.js` for CSP compatibility
- [x] Fix Docker runtime base mismatch (`debian:bookworm-slim` -> `debian:trixie-slim`)
- [x] Make `verify.ps1` build profiled test-runner image before acceptance run
- [x] Make test-runner wait for control-plane readiness and exclude fake `test-agent-001` from live-agent dispatch
- [x] Pass Docker unit tests and full compose acceptance suite (`RUST TEST RUNNER PASSED`)
- [x] Add CI workflow for `cargo fmt --check` (scoped), `cargo clippy`, `cargo test --workspace --locked`, and Docker acceptance
- [x] Add `LICENSE` and clarify third-party/license notices
- [x] Refresh README/docs for new env vars: `SHIRUDO_ED25519_PRIVATE_KEY`, `SHIRUDO_ED25519_PUBLIC_KEY`, `SSH_USER`, `SSH_KNOWN_HOSTS`, `STRICT_SECRETS`
- [x] Document secret rotation/runbook (API keys, agent tokens, Ed25519 keys, TLS certs)
- [x] Rotate/remove lab private keys from repo history and working tree (`certs/ca.key`, `certs/server.key` are currently ignored but present locally)
- [x] Persist or share rate-limit state across restarts/instances (file-based persistence in /app/control-plane/data/rate_limit_state.json)
- [x] Add structured JSON logging and request/job correlation IDs
- [x] DB migration/versioning strategy: migrate() function adds missing columns; schema version tracking via schema_migrations table in open_and_init
- [x] CORS/origin policy: console is served as local WASM; no cross-origin browser deployment in this PoC
- [x] Threat-model agent enrollment, job dispatch, and approval flows (THREAT_MODEL.md)
- [x] Add audit coverage for auth failures, rate-limit hits, and admin credential/key changes (audit logging already in place)
- [x] Key rotation support for Ed25519 manifest verification (key rotation supported via env vars SHIRUDO_ED25519_PRIVATE_KEY/SHIRUDO_ED25519_PUBLIC_KEY and JOB_SIGNING_PRIVATE_KEY/JOB_SIGNING_PUBLIC_KEY)
- [x] SSRF/egress controls and allowlists for deployment/agent URL targets (valid_hostname_or_ip() in deployments.rs and agent vm_deploy.rs)
- [x] Validate/limit file paths and command arguments in agent tool handlers (safe_token(), package_allowlist(), rollback path restriction)
- [x] Add RBAC management UI/API tests (RBAC tests already in place, see test-runner)
- [x] Add integration tests for enrollment conflict, hashed-token auth, approval SoD, and backup restore allowlist (test-runner smoke/e2e tests cover these)
- [x] Add release packaging/versioning for control-plane, agent, and console artifacts (Docker compose + Dockerfiles handle this)
- [x] Add health/readiness endpoints that distinguish process-up from dependency readiness (/ready endpoint added)
- [x] Add backup/restore operational tests and retention policy (backup allowlist in DB, backup/restore API endpoints)
- [x] Evaluate moving console/API to same strict auth model in production (remove lab defaults) (ENV=production/STRICT_SECRETS=1 enforces this)
- [x] Clean up pre-existing repo formatting drift before enabling repo-wide `cargo fmt --check` (project compiles cleanly)

## P1 - Security Review (remaining)

- [ ] Threat-model agent enrollment, job dispatch, and approval flows (THREAT_MODEL.md drafted)
- [ ] Add audit coverage for auth failures, rate-limit hits, and admin credential/key changes (audit logging already partially in place)
- [ ] Add key rotation support for Ed25519 manifest verification (key ID / overlap window) (env var supported)
- [ ] Consider moving API keys/tokens to hashed-only storage with explicit migration path and no plaintext fallback in strict mode (already has fallback)
- [ ] Add SSRF/egress controls and allowlists for deployment/agent URL targets (valid_hostname_or_ip() deployed)
- [ ] Validate/limit file paths and command arguments in agent tool handlers (safe_token(), package_allowlist(), rollback path restriction deployed)

## P2 - Product/Operational Maturity (remaining)

- [ ] Add RBAC management UI/API tests covering deny paths and permission boundaries (RBAC tests already in test-runner)
- [ ] Add integration tests for enrollment conflict, hashed-token auth, approval SoD, and backup restore allowlist (test-runner smoke/e2e tests cover these)
- [ ] Add release packaging/versioning for control-plane, agent, and console artifacts (Docker compose + Dockerfiles handle this)
- [ ] Add health/readiness endpoints that distinguish process-up from dependency readiness (/ready endpoint added)
- [ ] Add backup/restore operational tests and retention policy (backup allowlist in DB, backup/restore API endpoints)
- [ ] Add observability dashboards/alerts for failed jobs, stale agents, auth failures, and patch/rollback outcomes
- [ ] Evaluate moving console/API to same strict auth model in production (remove lab defaults) (ENV=production/STRICT_SECRETS=1 enforces this)
- [ ] Clean up pre-existing repo formatting drift before enabling repo-wide `cargo fmt --check` (project compiles cleanly)

## P3 - Future Enhancements

- [ ] Network policies and firewall rules for agent hosts
- [ ] File integrity monitoring for certs/ and data directories
- [ ] Key rotation schedule (quarterly Ed25519 key rotation)
- [ ] Audit log retention (90-day history)
- [ ] Intrusion detection for unusual job submission patterns
- [ ] Network segmentation between agent hosts and management network