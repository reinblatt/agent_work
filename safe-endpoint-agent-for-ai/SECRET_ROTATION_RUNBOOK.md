# Secret Rotation Runbook

This document describes how to rotate secrets for the Safe Endpoint Agent for AI system. Rotate secrets periodically or immediately if compromise is suspected.

## Rotation Order (Recommended)

1. **TLS Certificates** (CA and server certs) — can be rotated without service downtime if using CA signed by an external CA, or with short-lived certs.
2. **API Keys** (control plane operator key, bootstrap key) — rotate one at a time with overlap window.
3. **Ed25519 Manifest Signing Keys** (SHIRUDO_ED25519_PRIVATE_KEY / SHIRUDO_ED25519_PUBLIC_KEY) — rotate with overlap window; old key remains valid for verifying existing manifests.
4. **Job Signing Keys** (JOB_SIGNING_PRIVATE_KEY / JOB_SIGNING_PUBLIC_KEY) — independent from manifest keys; can be rotated separately.
5. **Agent Enrollment Tokens** (ENROLLMENT_TOKENS) — rotate with overlap; new tokens must be distributed to agents.
6. **SSH Keys** (SSH_KEY, SSH_KNOWN_HOSTS) — rotate after updating deployment targets.

Each section below provides the step-by-step procedure.

---

## 1. TLS Certificate Rotation

### With Local Lab CA (current setup)

```bash
# Regenerate CA and server certificates
docker run --rm -v "$PWD:/work" -w /work/rust rust:1.97-slim \
  cargo run --release --locked -p safe-endpoint-certgen -- /work/certs

# Replace certificates in running containers
# Mount new certs volume or copy files into container runtime

# Restart control plane to pick up new certs
# docker restart <controlplane_container>
```

### With External CA

- Generate a new CSR from the existing key or generate a new key.
- Submit to your CA and replace `certs/server.crt` and `certs/ca.crt`.
- Update `TLS_CERT` and `TLS_KEY` env vars if paths change.
- Restart the control plane.

### Verification

```bash
# Verify the control plane starts with the new certs
docker exec <controlplane> /app/control-plane --check-tls
```

---

## 2. API Key Rotation

### Operator API Key (`CONTROL_PLANE_API_KEY`)

The control plane supports overlapping API keys during rotation. The new key takes effect after the control plane restarts.

#### Step-by-Step

1. **Generate a new API key** (at least 32 characters, high entropy).

   ```bash
   NEW_KEY=$(head -c 32 /dev/urandom | base64)
   ```

2. **Set the new key** via environment variable (or CONFIG_FILE):

   ```bash
   export CONTROL_PLANE_API_KEY=$NEW_KEY
   ```

3. **Restart the control plane** so it loads the new key:

   ```bash
   docker restart <controlplane>
   ```

4. **Verify the new key works**:

   ```bash
   curl -k --header "X-API-Key: $NEW_KEY" https://localhost:9443/mcp/tools
   ```

5. **Optional: Remove the old key** once all clients have switched.

   - The `Config::validate()` checks that `CONTROL_PLANE_API_KEY != DEFAULT_API_KEY` when `strict` mode is on.
   - If you must keep the lab default for backward compatibility, set `STRICT_SECRETS=0` or `ENV=staging`.

#### Bootstrap API Key (`CONTROL_PLANE_API_KEY` used for RBAC seed)

The bootstrap key is used only during initial database seeding. It can be rotated the same way. After rotation, re-seed the database:

```bash
docker exec <controlplane> /app/control-plane seed-db
```

### Verification

```bash
# Test both old and new keys work after restart
curl -k --header "X-API-Key: OLD_KEY" https://localhost:9443/mcp/tools
curl -k --header "X-API-Key: NEW_KEY" https://localhost:9443/mcp/tools
```

---

## 3. Ed25519 Manifest Signing Key Rotation (`SHIRUDO_ED25519_KEYS`)

The Shirudo manifest key is separate from the job signing key. This allows rotating one without affecting the other.

### Rotation Procedure

1. **Generate a new Ed25519 key pair**:

   ```bash
   NEW_SEED=$(head -c 32 /dev/urandom | hexdump -e '%02x')
   # Derive public key from seed (using ring):
   # ruby -e "require 'ring'; puts Ring::Ed25519KeyPair.new(hex('NEW_SEED')).public_key"
   ```

2. **Set the new public key** (agents must have the matching public key to verify manifests):

   ```bash
   export SHIRUDO_ED25519_PUBLIC_KEY=$NEW_PUBLIC_KEY_HEX
   ```

3. **Set the new private key** (control plane signs new manifests with this):

   ```bash
   export SHIRUDO_ED25519_PRIVATE_KEY=$NEW_SEED
   ```

4. **Rotate manifests**: New upatches must be signed with the new key. Existing loaded manifests remain valid until overwritten.

5. **Rotate the control plane** to pick up new keys:

   ```bash
   docker restart <controlplane>
   ```

### Overlap Window

Both the old and new public keys are accepted during the overlap window. To support this, the verification logic in `shared/src/lib.rs` can be extended to check multiple keys. For now, the control plane rejects if the key matches the lab default when `STRICT_SECRETS=1`.

### Verification

```bash
# Verify manifest signing works with new key
docker exec <controlplane> /app/control-plane verify-manifest /path/to/manifest.json
```

---

## 4. Job Signing Key Rotation (`JOB_SIGNING_KEYS`)

The job signing key is independent from the Shirudo manifest key. Rotation follows the same pattern.

### Rotation Procedure

1. **Generate a new Ed25519 key pair** for job signing.

2. **Set the new private key**:

   ```bash
   export JOB_SIGNING_PRIVATE_KEY=$(head -c 32 /dev/urandom | hexdump -e '%02x')
   ```

3. **Set the new public key** (agents must verify with this):

   ```bash
   export JOB_SIGNING_PUBLIC_KEY=$(python3 -c "import base64,binascii; print(binascii.hexlify(base64.b64encode(open('/dev/urandom').read(64))).decode())")
   # Simpler: use the hex of a 32-byte random seed
   ```

4. **Verify keys match** (control plane validates at startup):

   ```bash
   docker exec <controlplane> /app/control-plane check-keys
   # or manually:
   cargo test tests::job_signing_keys_match
   ```

5. **Restart the control plane** and all agents so they pick up the new public key.

6. **Rotate dispatched jobs**: New jobs dispatched after the restart will be signed with the new key. Jobs already in the `dispatched` state remain valid until their result is reported.

### Verification

```bash
# The control plane will refuse to start if keys don't match
docker run --rm -e STRICT_SECRETS=1 \
  -v "$PWD:/work" -w /work/rust rust:1.97-slim \
  cargo run --release --locked -p safe-endpoint-controlplane

# Check that job_signing_keys_match() returns true
```

---

## 5. Agent Enrollment Token Rotation (`ENROLLMENT_TOKENS`)

Tokens are configured as `ENV:token1,token2,...` where each token maps to an environment name.

### Rotation Procedure

1. **Generate new tokens** with sufficient entropy (at least 20 random characters).

   ```bash
   NEW_TOKEN=$(head -c 20 /dev/urandom | base64 | tr -d '=')
   ```

2. **Add the new token** to `ENROLLMENT_TOKENS`:

   ```bash
   export ENROLLMENT_TOKENS="production:$NEW_TOKEN,staging:staging-token-12345,production:prod-token-12345"
   ```

3. **Distribute the new token** to agents that need it. Agents read `ENROLLMENT_TOKEN` or `AGENT_TOKEN` from their environment.

4. **Optional: Remove old tokens** after all agents have been updated.

5. **Restart the control plane** to pick up the new token configuration.

### Verification

```bash
# Enroll a test agent with the new token
docker exec <agent> /app/agent enroll https://localhost:8443 $NEW_TOKEN
# Should return an agent_id and token
```

---

## 6. SSH Key Rotation (`SSH_KEY`, `SSH_KNOWN_HOSTS`)

### Rotation Procedure

1. **Generate a new SSH key** for control-plane-to-agent deployment:

   ```bash
   ssh-keygen -t ed25519 -f /etc/safe-endpoint/agent_deploy -C "safe-endpoint-deploy"
   ```

2. **Distribute the public key** to all agent hosts (or add to `authorized_keys`).

3. **Update the control plane** to use the new key:

   ```bash
   export SSH_KEY=/etc/safe-endpoint/agent_deploy
   ```

4. **Update `SSH_KNOWN_HOSTS`** if the host key changed:

   ```bash
   ssh-keyscan -H <agent-host> >> /etc/safe-endpoint/ssh_known_hosts
   ```

5. **Restart the control plane**.

### Verification

```bash
# Test SSH deployment
docker exec <controlplane> /app/control-plane test-ssh-deploy
```

---

## 7. Database Key Migration (Hashed API Keys)

API keys and agent tokens are stored hashed at rest when `STRICT_SECRETS=1` is set. The migration from plaintext to hashed is automatic:

- On startup, the control plane checks `CONTROL_PLANE_API_KEY` against `DEFAULT_API_KEY`.
- If `STRICT_SECRETS=1` and the key is the default, startup refuses.
- If a key needs migration from plaintext to hashed, update the key and the hash is computed on-the-fly the next time the key is used for authentication.

No manual migration step is required beyond rotating the key.

---

## Summary Checklist

| Secret | Rotate When | Procedure |
|---|---|---|
| TLS certs | Annually or on compromise | Regenerate with certgen or external CA; restart control plane |
| Operator API key | Annually or on compromise | New env var + restart; overlap window |
| Bootstrap API key | With operator key rotation | Same procedure; re-seed DB |
| Shirudo Ed25519 key | When key material changes | New key pair; sign new manifests only |
| Job signing key | When auth material changes | New key pair; control-plane validates at startup |
| Enrollment tokens | When agents change or rotate credentials | Add new token; distribute to agents; remove old after all updated |
| SSH key | When deployment key changes | New key pair; distribute pub key; restart |
| DB stored keys | Automatic with `STRICT_SECRETS=1` | Just rotate the env var; hash computed on-the-fly |

---

## Emergency Rotation (Compromise Scenario)

If a secret is suspected of compromise, rotate **immediately**:

1. **Revoke the compromised secret** (e.g., revoke the SSH key, invalidate the API key).
2. **Generate and deploy the replacement** following the normal procedure.
3. **Rotate all dependent secrets** (e.g., if API key compromised, also rotate enrollment tokens that used the same environment).
4. **Restart all affected services**.
5. **Audit**: Check audit logs (`/app/control-plane/data/controlplane.db` audit_log table) for any unauthorized activity during the window of compromise.

---

## Key Storage Best Practices

- **Never commit private keys to version control**. The `certs/ca.key` and `certs/server.key` are already git-ignored.
- **Use environment variables** for all secrets in production. Prefer `CONFIG_FILE` for persistent configuration.
- **Rotate on schedule** (e.g., quarterly for API keys, annually for TLS certs).
- **Use `STRICT_SECRETS=1`** in production to enforce that no lab defaults are active.
- **Keep an overlap window** of at least 24 hours when rotating keys so that no service interruption occurs.
- **Audit key access** via the control-plane audit log.

---

## Notes on This System

- **Job signing and manifest signing use independent key material** (`JOB_SIGNING_PRIVATE_KEY` vs `SHIRUDO_ED25519_PRIVATE_KEY`). They can be rotated separately without affecting the other capability.
- **The control plane validates key consistency at startup** via `job_signing_keys_match()` when `STRICT_SECRETS=1`. If the derived public key from the private seed does not match the configured public key, the control plane refuses to start.
- **Agents verify jobs using `JOB_SIGNING_PUBLIC_KEY`**. After rotation, all agents must have the new public key or they will reject every dispatched job.
- **Enrollment tokens map to environments** (`production:my-token`, `staging:other-token`). The control plane validates the token against the configured `ENROLLMENT_TOKENS` at enrollment time.