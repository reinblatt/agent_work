# A Safe Endpoint Agent for the AI-Agent Era

*Idea brief, November 2026. Early concept, not validated.*

## One-line pitch

A tiny, auditable root agent for Linux servers that lets AI agents (and humans) do real IT work through typed, permissioned actions, without ever handing out a raw shell.

## The problem

- AI agents are starting to act on real systems with real credentials. Failure is no longer a bad answer, it is an action taken with authority.
- Today's endpoint management tools (RMM, device management, EDR agents) were built for humans. Many are broad "run anything as root" agents that auto-update from the cloud. That design has been the attack path in past supply-chain incidents (SolarWinds, Kaseya) and the cause of outages (CrowdStrike, 2024).
- Sysadmins still lose hours to two chores: patching without breaking production, and diagnosing a broken host at 3 a.m.

## The idea

An endpoint agent that is powerful but hard to abuse, and designed from day one for AI agents to call safely.

**Design principles**

1. **Tiny, stable core.** Roughly 2-5 MB, written in Rust or Go. It only handles enrollment, secure comms, signature verification, and module loading. Because it does so little, it rarely needs updating.
2. **Capabilities as signed modules.** Patching, inventory, remediation, and so on are separate modules pulled on demand and sandboxed (WASM is a good fit). Idle machines carry almost nothing.
3. **Outbound-only connection.** The agent opens a mutual-TLS connection to the control plane and listens on no ports.
4. **Root, but gated.** Every action passes a local policy check and carries a short-lived signed authorization. Destructive actions can require human approval. Nothing runs just because the cloud said so.
5. **Safe updates.** Code signing with offline or threshold keys, staged rollouts (1%, 10%, 100%), automatic rollback, and a kill switch. No kernel driver unless truly needed.
6. **Tamper-evident audit log** of every command, who approved it, and the result.
7. **Typed tool interface (MCP-style).** AI agents call named, versioned actions with structured inputs and outputs. No arbitrary shell in v1.

## Two core actions (Linux first)

### 1. Safe patch with automatic rollback

Patching is the most universal sysadmin pain: everyone knows they should do it, and many delay because an update that breaks production is worse than the vulnerability.

`patch_host(scope, window)`

1. Snapshot state: package list, configs, and a filesystem snapshot where available (LVM, Btrfs, ZFS).
2. Pre-check: disk space, service health, pending reboot.
3. Apply the updates (for example, security updates only).
4. Run health checks: services up, ports listening, optional app-level probe.
5. Roll back automatically if checks fail, and report exactly what changed.

Why it suits AI agents: the blast radius is bounded. An agent can say "patch everything exposed to CVE-X," and the rollback guarantee makes that safe to allow.

### 2. Diagnose a host (read-only), then propose a fix

`diagnose_host(symptom)`

Collects in seconds what a sysadmin would spend 20 minutes gathering:

- Failed or flapping services and their recent logs
- Resource pressure: disk, inodes, memory, load
- Recent changes: package updates, config edits, new users, cron jobs, listening ports

It returns a structured JSON evidence bundle. An AI agent or a human reasons over it. Any fix goes through a separate, narrowly scoped action (for example "restart service X"), each with its own approval rule.

Because it is read-only, it can ship on day one with very little security risk, and it builds the trust needed to allow write actions later.

### Why these two together

- Diagnosis finds the problem; patching fixes a whole class of problems. Both work on one host or a fleet.
- Both reduce risk, which is a different pitch from incumbents' "do anything."
- Each maps cleanly to a typed tool call.

## MVP scope (about 10-12 weeks, 3 people)

- Linux agent for Debian/Ubuntu and RHEL-family only
- Under 20 MB RAM and near-zero idle CPU
- Enrollment, heartbeat, hardware and software inventory
- The two actions above, plus a small set of narrow follow-up actions (restart service, fetch file)
- Multi-tenant control plane with a job queue, per-action policy, and a simple console
- Signed module updates with staged rollout and rollback
- An MCP-style interface so AI agents can call the actions
- Out of scope for now: Windows and macOS, EDR detection, arbitrary shell access, and AI features inside the product itself

## Policy examples

- Patching on staging: auto-approved. On production: requires human approval.
- Diagnose: allowed for any enrolled host.
- Restart service: allowed for an allowlist of services only.

## Competition and risks

- **Crowded neighborhood.** NinjaOne, Datto, ConnectWise, Tanium, Action1, Intune, and open-source tools like Tactical RMM and Fleet already cover much of endpoint management. "Does everything" is not a differentiator. "Safest, and built for AI agents" is the angle.
- **Trust is the product.** A root agent will be scrutinized. Plan an external security audit early and publish the threat model.
- **Incumbents will add AI.** Their advantage is distribution. Ours is a clean, minimal design with no legacy surface.
- **Linux-only limits the market at first.** It is a deliberate wedge, not the end state.

## Why this could be big

If AI agents are going to administer systems, they need a control layer that makes their actions bounded, reviewable, and reversible. This is that layer for the endpoint, and it connects to the broader need for least-privilege identity and runtime policy for agents.

## First steps

1. Build the core agent plus the two actions on one distro.
2. Interview 10 sysadmins, MSP owners, or platform engineers: what would make them let an AI agent touch production, and what would make them distrust a new root agent?
3. Write the threat model and schedule an outside security review.
4. Run a pilot on 3-5 friendly fleets and measure patch success rate, rollback rate, and time saved per incident.

## Lab environment

Research belongs on a small fleet that behaves like the place we would actually install: a few Linux servers, an outbound-only agent, and a control plane the agent calls home to.

**Where Docker fits.** Docker is the right place for the control plane, the package mirror, and the scripted or AI caller. Those are services. It is a weak stand-in for the endpoints. A container shares the host kernel, so LVM, Btrfs, and ZFS snapshots, a real reboot, SELinux or AppArmor as the host enforces them, and a package update that can break the machine never show up. Rollback inside a container is "throw the container away," which is a different mechanism than restoring a server. Use Docker to build and contract-test the control plane early. Keep the patch, diagnosis, and rollback work on VMs (local or a small cloud account) that boot Ubuntu, Debian, and Rocky with systemd.

**Instance choice.** Six `t3.micro` instances in us-east-1 (2 vCPU, 1 GB, x86). One per endpoint role. Stop them when the session ends. On-demand is about $0.0104/hour. A public IPv4 is about $0.005/hour and goes away when the instance stops, so skip Elastic IPs and skip a NAT gateway. gp3 disk is $0.08/GB-month and keeps billing while the volume exists; 10 GB × 6 is about $4.80/month. Ten hours a week is about $9/month all-in. Leaving the same six on all month is about $72, mostly compute and public addresses. Use Rocky or Alma, not a RHEL AMI. A new AWS account (since July 2025) also starts with credits that can cover this until they run out.

**What it stands in for.** A platform team or MSP Linux estate in the MVP shape: Debian/Ubuntu and RHEL-family hosts, staging and production treated differently, no inbound management ports, and an operator (human or AI) that can only call named actions.

**Layout.** Control plane and package mirror run in Docker on the laptop. The six endpoints are `t3.micro`.

| Role | Instance | Why it is there |
| --- | --- | --- |
| Ubuntu 24.04 staging | t3.micro | Auto-approve patches. AppArmor on. |
| Ubuntu 24.04 production | t3.micro | Same distro, human approval required. |
| Debian 12 | t3.micro | Different apt defaults and unattended-upgrades behavior. |
| Rocky or Alma 9 | t3.micro | dnf, and SELinux enforcing. |
| Diagnosis host | t3.micro | Planted faults for `diagnose_host`. |
| Rollback host | t3.micro | A security update that fails health checks and must roll back. |

**Make the disks and the breakage realistic.**

- Filesystems split on purpose: one LVM, one Btrfs, one ZFS, one plain ext4 with no snapshot. Rollback has to work when a snapshot exists and when it does not (package list and config restore).
- Each host runs a small realistic stack: nginx or caddy, PostgreSQL or a stub app, journald, cron, and NTP. One service is on an allowlist for restart; one is not.
- Diagnosis host, prepared in advance: a failed or flapping unit, a nearly full disk or inode table, a recent package change, a new local user, an extra listening port, and a config edit. `diagnose_host` should return that evidence as structured JSON in seconds.
- Rollback host: a package or config that comes up unhealthy after a security update (service down or port not listening). The action must restore the previous state and report exactly what changed.
- One host sits behind egress that allows only TCP 443 to the control plane. Enrollment and jobs still have to work. No host opens a management port.

**How the lab is driven.** A scripted caller, and later a local AI agent, talks to the control plane the way a customer agent would: `patch_host`, `diagnose_host`, `restart_service`, `fetch_file`. Inputs and outputs stay typed. There is no shell action in the lab, because there is none in v1. Staging patches run without a person. Production patches wait for an approval in the console. Short-lived signed authorizations expire if nobody approves them.

**What “good” means in this lab.** Idle agent under 20 MB RAM. Patch success and automatic rollback both observed on apt and dnf. Diagnosis bundle matches the faults that were planted. An action aimed at a non-allowlisted service is refused and shows up in the audit log. A bad module build rolls back on the canary host and does not reach the rest. Those are the same measurements as the later 3–5 fleet pilot: patch success rate, rollback rate, and time to a usable diagnosis.

**Left out on purpose.** Windows, macOS, a kernel EDR driver, and arbitrary command execution. Adding them would make the lab look like a different product than the one we would deploy first.

## Open questions

- Which buyer feels this pain most: MSPs, platform teams, or security teams?
- Open-source the core agent for trust, and charge for the control plane?
- How much autonomy do customers actually want to give agents in production?

## Product decisions (2026-11-25)

- Read-only work needs no separate approval: `diagnose_host`, `fetch_file`, and vulnerability assessment. This narrows the earlier approval model, not the action set.
- Every mutating action requires explicit human approval regardless of staging/production/rollback role: `patch_host`, `restart_service`, `apply_patch`, `rollback_patch`. This supersedes the MVP examples and lab notes where staging patching and service restart were auto-approved.
- AI agents integrate over HTTP MCP-style endpoints. They may assess and propose actions, but mutating actions wait for human approval. Human and AI callers must both be attributed.
- Vulnerability tracking uses NVD (`nvd.nist.gov`) CVE/severity data matched to assets by CPE/package inventory. A local curated patch catalog supplies patch availability, hot-patch availability, and reboot-required metadata; NVD does not supply patch availability. Prefer hot patches whenever no reboot is required.
- Audit logs must attribute platform actions with: human requester, AI agent requester, on-behalf-of human, approver, agent, action, result.
- Lab limits: Docker simulates hosts; NVD calls are cache-backed with a seed fallback so the lab works offline.
- Shirudo is a useful future enforcement/attestation layer, especially as a replacement for the simulated hot-patch path, but the current lab uses a PoC adapter only. Production needs a patched kernel/signed-loader ABI, real eBPF enforcement, TPM 2.0 measured boot/attestation, and proper key management; local VMs are the right next target.
- The PoC adapter keeps the contract useful today: signed upatch manifests, agent-side signature verification, approval-gated deployment, simulated enforcement state, deterministic PCR-style evidence, and audit attribution. Caller-supplied manifests are not trusted.
- Current lab scope is Docker-only: no cloud resources, VMs, or real external hosts. The earlier cloud fleet lab notes remain product intent, not active implementation scope.
- The codebase is Rust-only under `rust/`: control plane, agents, WASM console, certificate generator, and acceptance runner are all Rust crates. The lab serves `https://localhost:9443`; Docker Compose is deployment configuration only.
