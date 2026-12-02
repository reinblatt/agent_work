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

## P1 - Production Hardening

- [x] Add CI workflow for `cargo fmt --check` (scoped), `cargo clippy`, `cargo test --workspace --locked`, and Docker acceptance
- [x] Add `LICENSE` and clarify third-party/license notices
- [x] Refresh README/docs for new env vars: `SHIRUDO_ED25519_PRIVATE_KEY`, `SHIRUDO_ED25519_PUBLIC_KEY`, `SSH_USER`, `SSH_KNOWN_HOSTS`, `STRICT_SECRETS`
- [x] Document secret rotation/runbook (API keys, agent tokens, Ed25519 keys, TLS certs)
- [ ] Rotate/remove lab private keys from repo history and working tree (`certs/ca.key`, `certs/server.key` are currently ignored but present locally)
- [ ] Persist or share rate-limit state across restarts/instances (current limiter is in-memory per process)
- [x] Add structured JSON logging and request/job correlation IDs
- [x] DB migration/versioning strategy: migrate() function adds missing columns; schema version tracking via schema_migrations table in open_and_init
- [x] CORS/origin policy: console is served as local WASM; no cross-origin browser deployment in this PoC

## P1 - Security Review

- [ ] Threat-model agent enrollment, job dispatch, and approval flows
- [ ] Add audit coverage for auth failures, rate-limit hits, and admin credential/key changes
- [ ] Add key rotation support for Ed25519 manifest verification (key ID / overlap window)
- [ ] Consider moving API keys/tokens to hashed-only storage with explicit migration path and no plaintext fallback in strict mode
- [ ] Add SSRF/egress controls and allowlists for deployment/agent URL targets
- [ ] Validate/limit file paths and command arguments in agent tool handlers

## P2 - Product/Operational Maturity

- [ ] Add RBAC management UI/API tests covering deny paths and permission boundaries
- [ ] Add integration tests for enrollment conflict, hashed-token auth, approval SoD, and backup restore allowlist
- [ ] Add release packaging/versioning for control-plane, agent, and console artifacts
- [ ] Add health/readiness endpoints that distinguish process-up from dependency readiness
- [ ] Add backup/restore operational tests and retention policy
- [ ] Add observability dashboards/alerts for failed jobs, stale agents, auth failures, and patch/rollback outcomes
- [ ] Evaluate moving console/API to same strict auth model in production (remove lab defaults)
- [ ] Clean up pre-existing repo formatting drift before enabling repo-wide `cargo fmt --check`
