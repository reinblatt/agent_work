use crate::util;
use safe_endpoint_shared::{as_string, env_or, now};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::Path;
use std::process::Command;

const PATCH_STATE_FILE: &str = "/tmp/safe-endpoint-agent/patch-state.json";
const HOTPATCH_STATE_FILE: &str = "/tmp/safe-endpoint-agent/hotpatch-state.json";
const LAB_PACKAGE_TARGET: &str = "safe-endpoint-lab-patch";
const LAB_PACKAGE_REPO: &str = "/opt/lab-packages";

pub fn patch(payload: &Value) -> Value {
    let scope = as_string(payload.get("scope")).unwrap_or_else(|| "security".to_string());
    let window = payload.get("window").cloned().unwrap_or(Value::Null);
    let patch_id = payload.get("patch_id").cloned().unwrap_or(Value::Null);
    let method = payload.get("method").cloned().unwrap_or(Value::Null);
    let package = as_string(payload.get("package"));
    let fixed_version = as_string(payload.get("fixed_version"));
    let fixed_value = util::string_or_null(fixed_version.clone());
    let requested_value = util::string_or_null(package.clone());

    let configured_mode = env_or("PATCH_MODE", "simulate").to_ascii_lowercase();
    let mode = if configured_mode == "real" && real_available() {
        "real".to_string()
    } else {
        "simulate".to_string()
    };

    let mut snapshot = snapshot_state();
    set(&mut snapshot, "method", method.clone());
    set(&mut snapshot, "patch_id", patch_id.clone());
    set(&mut snapshot, "fixed_version", fixed_value.clone());
    set(&mut snapshot, "requested_package", requested_value.clone());

    if method.as_str() == Some("hot_patch") {
        return hot_patch(
            &scope,
            &window,
            &patch_id,
            &method,
            &package,
            &fixed_version,
            &mode,
            snapshot,
            payload,
        );
    }

    let use_requested = mode == "real"
        && package
            .as_deref()
            .map(|value| safe_token(value) && package_allowed(value))
            .unwrap_or(false)
        && fixed_version.as_deref().map(safe_token).unwrap_or(true);
    let target = if use_requested {
        package.clone().unwrap_or_default()
    } else {
        env_or("PATCH_TARGET_PACKAGE", LAB_PACKAGE_TARGET)
    };

    if mode == "real" && target == LAB_PACKAGE_TARGET && !use_requested {
        reset_lab_package();
    }

    set(&mut snapshot, "mode", json!(mode));
    set(&mut snapshot, "package", json!(target));
    set(
        &mut snapshot,
        "applied_fixed_version",
        if use_requested {
            fixed_value.clone()
        } else {
            Value::Null
        },
    );
    set(
        &mut snapshot,
        "package_version_before",
        util::string_or_null(package_version(&target)),
    );

    let precheck = run_precheck(&mode, &target, use_requested);
    if precheck.get("passed").and_then(Value::as_bool) != Some(true) {
        let rollback_result = rollback(&snapshot);
        let empty_apply = apply_result("failed", Vec::new(), Vec::new(), Value::Null, patch_id.clone());
        let mut result = result_base(
            &scope,
            &window,
            "failed",
            &mode,
            &method,
            &patch_id,
            false,
            package_result(&snapshot, &empty_apply),
            public_snapshot(&snapshot),
        );
        insert(&mut result, "precheck", precheck);
        insert(&mut result, "rollback", rollback_result);
        add_cve(&mut result, payload);
        return Value::Object(result);
    }

    let apply = apply_patch(&scope, &mode, &target, &fixed_version, use_requested, &patch_id);
    set(
        &mut snapshot,
        "package_version_after",
        util::string_or_null(package_version(&target)),
    );
    let package_result_value = package_result(&snapshot, &apply);
    let changes = apply
        .get("changes")
        .cloned()
        .unwrap_or_else(|| json!([]));

    if apply
        .get("status")
        .and_then(|value| as_string(Some(value)))
        .as_deref()
        != Some("success")
    {
        let rollback_result = rollback(&snapshot);
        let mut result = result_base(
            &scope,
            &window,
            "failed",
            &mode,
            &method,
            &patch_id,
            false,
            package_result_value,
            public_snapshot(&snapshot),
        );
        insert(&mut result, "changes", changes);
        insert(&mut result, "precheck", precheck);
        insert(&mut result, "rollback", rollback_result);
        add_cve(&mut result, payload);
        return Value::Object(result);
    }

    let health = health_check();
    if health.get("passed").and_then(Value::as_bool) != Some(true) {
        let rollback_result = rollback(&snapshot);
        let mut result = result_base(
            &scope,
            &window,
            "rolled_back",
            &mode,
            &method,
            &patch_id,
            false,
            package_result_value,
            public_snapshot(&snapshot),
        );
        insert(&mut result, "changes", changes);
        insert(&mut result, "precheck", precheck);
        insert(&mut result, "health", health);
        insert(&mut result, "rollback", rollback_result);
        add_cve(&mut result, payload);
        return Value::Object(result);
    }

    let mut result = result_base(
        &scope,
        &window,
        "success",
        &mode,
        &method,
        &patch_id,
        false,
        package_result_value,
        public_snapshot(&snapshot),
    );
    insert(&mut result, "changes", changes);
    insert(&mut result, "precheck", precheck);
    insert(&mut result, "health", health);
    add_cve(&mut result, payload);
    Value::Object(result)
}

pub fn rollback_patch(snapshot: &Value) -> Value {
    rollback(snapshot)
}

fn hot_patch(
    scope: &str,
    window: &Value,
    patch_id: &Value,
    method: &Value,
    package: &Option<String>,
    fixed_version: &Option<String>,
    mode: &str,
    mut snapshot: Value,
    payload: &Value,
) -> Value {
    let target = package
        .clone()
        .unwrap_or_else(|| env_or("PATCH_TARGET_PACKAGE", LAB_PACKAGE_TARGET));
    let fixed_value = util::string_or_null(fixed_version.clone());
    set(&mut snapshot, "package", json!(target));
    set(&mut snapshot, "package_version_before", Value::Null);
    set(&mut snapshot, "package_version_after", Value::Null);
    set(&mut snapshot, "mode", json!(mode));

    let state = json!({
        "patch_id": patch_id,
        "package": target,
        "fixed_version": fixed_value,
        "applied_at": now()
    });
    let mut changes = Vec::new();
    let write_result = util::write_file(HOTPATCH_STATE_FILE, &state.to_string());
    let status = if write_result.is_ok() { "success" } else { "failed" };
    match write_result {
        Ok(()) => changes.push(format!("wrote {}", HOTPATCH_STATE_FILE)),
        Err(error) => changes.push(format!("hotpatch state write failed: {}", error)),
    }
    let apply = apply_result(status, changes, Vec::new(), fixed_value, patch_id.clone());
    let mut result = result_base(
        scope,
        window,
        status,
        mode,
        method,
        patch_id,
        true,
        package_result(&snapshot, &apply),
        public_snapshot(&snapshot),
    );
    insert(
        &mut result,
        "changes",
        apply.get("changes").cloned().unwrap_or(json!([])),
    );
    add_cve(&mut result, payload);
    Value::Object(result)
}

fn result_base(
    scope: &str,
    window: &Value,
    status: &str,
    mode: &str,
    method: &Value,
    patch_id: &Value,
    hot_patch: bool,
    package: Value,
    snapshot: Value,
) -> Map<String, Value> {
    let mut result = Map::new();
    result.insert("action".to_string(), json!("patch_host"));
    result.insert("scope".to_string(), json!(scope));
    result.insert("window".to_string(), window.clone());
    result.insert("status".to_string(), json!(status));
    result.insert("mode".to_string(), json!(mode));
    result.insert("method".to_string(), method.clone());
    result.insert("hot_patch".to_string(), json!(hot_patch));
    result.insert("patch_id".to_string(), patch_id.clone());
    result.insert("package".to_string(), package);
    result.insert("snapshot".to_string(), snapshot);
    result
}

fn add_cve(result: &mut Map<String, Value>, payload: &Value) {
    if let Some(cve) = payload.get("cve_id") {
        result.insert("cve_id".to_string(), cve.clone());
    }
}

fn set(target: &mut Value, key: &str, value: Value) {
    if let Some(object) = target.as_object_mut() {
        object.insert(key.to_string(), value);
    }
}

fn insert(target: &mut Map<String, Value>, key: &str, value: Value) {
    target.insert(key.to_string(), value);
}

fn read_state(path: &str) -> Value {
    let mut state = json!({"path": path, "exists": false, "content": Value::Null});
    match fs::read_to_string(path) {
        Ok(content) => {
            set(&mut state, "exists", json!(true));
            set(&mut state, "content", json!(content));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => set(&mut state, "read_error", json!(error.to_string())),
    }
    state
}

fn snapshot_state() -> Value {
    let patch = read_state(PATCH_STATE_FILE);
    let hotpatch = read_state(HOTPATCH_STATE_FILE);
    json!({
        "path": patch.get("path").cloned().unwrap_or(json!(PATCH_STATE_FILE)),
        "exists": patch.get("exists").cloned().unwrap_or(json!(false)),
        "content": patch.get("content").cloned().unwrap_or(Value::Null),
        "read_error": patch.get("read_error").cloned().unwrap_or(Value::Null),
        "hotpatch": hotpatch
    })
}

fn public_snapshot(snapshot: &Value) -> Value {
    let content = snapshot.get("content").cloned().unwrap_or(Value::Null);
    let had_previous_state = content
        .as_str()
        .map(|value| !value.is_empty())
        .unwrap_or(false);
    let state = json!({
        "path": snapshot.get("path").cloned().unwrap_or(json!(PATCH_STATE_FILE)),
        "exists": snapshot.get("exists").cloned().unwrap_or(json!(false)),
        "content": content
    });
    let hotpatch = snapshot
        .get("hotpatch")
        .or_else(|| snapshot.get("hotpatch_state"))
        .filter(|value| value.is_object())
        .cloned()
        .unwrap_or_else(|| json!({"path": HOTPATCH_STATE_FILE, "exists": false, "content": Value::Null}));
    let hotpatch_path = hotpatch
        .get("path")
        .and_then(|value| as_string(Some(value)))
        .unwrap_or_else(|| HOTPATCH_STATE_FILE.to_string());
    let hotpatch_exists = hotpatch.get("exists").and_then(Value::as_bool).unwrap_or(false);
    let hotpatch_content = hotpatch.get("content").cloned().unwrap_or(Value::Null);
    let before = snapshot
        .get("package_version_before")
        .or_else(|| snapshot.get("version_before"))
        .cloned()
        .unwrap_or(Value::Null);
    let after = snapshot
        .get("package_version_after")
        .or_else(|| snapshot.get("version_after"))
        .cloned()
        .unwrap_or(Value::Null);

    json!({
        "path": state.get("path").cloned().unwrap_or(json!(PATCH_STATE_FILE)),
        "exists": state.get("exists").cloned().unwrap_or(json!(false)),
        "had_previous_state": had_previous_state,
        "content": state.get("content").cloned().unwrap_or(Value::Null),
        "state": state,
        "mode": snapshot.get("mode").cloned().unwrap_or(Value::Null),
        "method": snapshot.get("method").cloned().unwrap_or(Value::Null),
        "package": snapshot.get("package").cloned().unwrap_or(Value::Null),
        "version_before": before,
        "version_after": after,
        "package_version_before": before,
        "package_version_after": after,
        "patch_id": snapshot.get("patch_id").cloned().unwrap_or(Value::Null),
        "fixed_version": snapshot.get("fixed_version").cloned().unwrap_or(Value::Null),
        "applied_fixed_version": snapshot.get("applied_fixed_version").cloned().unwrap_or(Value::Null),
        "requested_package": snapshot.get("requested_package").cloned().unwrap_or(Value::Null),
        "hotpatch": hotpatch.clone(),
        "hotpatch_state": hotpatch,
        "hotpatch_path": hotpatch_path,
        "hotpatch_exists": hotpatch_exists,
        "hotpatch_content": hotpatch_content
    })
}

fn apply_result(
    status: &str,
    changes: Vec<String>,
    apt_tail: Vec<String>,
    fixed_version: Value,
    patch_id: Value,
) -> Value {
    json!({
        "status": status,
        "changes": util::string_array(changes),
        "apt_tail": util::string_array(apt_tail),
        "fixed_version": fixed_version,
        "patch_id": patch_id
    })
}

fn package_result(snapshot: &Value, apply: &Value) -> Value {
    let before = snapshot
        .get("package_version_before")
        .or_else(|| snapshot.get("version_before"))
        .cloned()
        .unwrap_or(Value::Null);
    let after = snapshot
        .get("package_version_after")
        .or_else(|| snapshot.get("version_after"))
        .cloned()
        .unwrap_or(Value::Null);
    let changed = before.is_string() && after.is_string() && before != after;
    json!({
        "name": snapshot.get("package").cloned().unwrap_or(Value::Null),
        "before": before,
        "after": after,
        "changed": changed,
        "apt_tail": apply.get("apt_tail").cloned().unwrap_or(json!([])),
        "fixed_version": apply.get("fixed_version").cloned().unwrap_or(Value::Null),
        "patch_id": apply.get("patch_id").cloned().unwrap_or(Value::Null)
    })
}

fn apply_patch(
    scope: &str,
    mode: &str,
    target: &str,
    fixed_version: &Option<String>,
    use_requested: bool,
    patch_id: &Value,
) -> Value {
    let mut changes = Vec::new();
    let mut state = json!({
        "scope": scope,
        "applied_at": now(),
        "source": "safe-endpoint-agent",
        "package": target
    });
    if use_requested {
        set(&mut state, "fixed_version", util::string_or_null(fixed_version.clone()));
    }
    match util::write_file(PATCH_STATE_FILE, &state.to_string()) {
        Ok(()) => changes.push(format!("wrote {}", PATCH_STATE_FILE)),
        Err(error) => changes.push(format!("state write skipped: {}", error)),
    }

    let fixed_value = if use_requested {
        util::string_or_null(fixed_version.clone())
    } else {
        Value::Null
    };

    if mode == "simulate" {
        changes.extend(simulated_update_lines(scope));
        let tail = util::tail_lines(&changes.join("\n"), 10);
        return apply_result("success", changes, tail, fixed_value, patch_id.clone());
    }

    if use_requested {
        if target == LAB_PACKAGE_TARGET && Path::new(LAB_PACKAGE_REPO).is_dir() {
            let version = fixed_version.as_deref().unwrap_or("2.0");
            let deb = format!("{}/{}_{}_all.deb", LAB_PACKAGE_REPO, target, version);
            if Path::new(&deb).is_file() {
                let args = vec!["install", "-y", deb.as_str()];
                let (code, stdout, stderr) = apt_install(&args);
                if code == 0 {
                    changes.push(format!("apt-get installed {}", deb));
                    return apply_result(
                        "success",
                        changes,
                        util::tail_lines(&stdout, 10),
                        fixed_value,
                        patch_id.clone(),
                    );
                }
                changes.push(format!("apt-get install {} failed", deb));
                changes.extend(util::tail_lines(&stderr, 10));
                return apply_result(
                    "failed",
                    changes,
                    util::tail_lines(&stderr, 10),
                    fixed_value,
                    patch_id.clone(),
                );
            }
        }

        let update_args = vec!["update", "-qq"];
        let (code, _, stderr) = apt_install(&update_args);
        if code != 0 {
            changes.push("apt-get update failed".to_string());
            changes.extend(util::tail_lines(&stderr, 10));
            return apply_result(
                "failed",
                changes,
                util::tail_lines(&stderr, 10),
                fixed_value,
                patch_id.clone(),
            );
        }
        changes.push("apt-get update completed".to_string());
        let package_target = match fixed_version {
            Some(version) => format!("{}={}", target, version),
            None => target.to_string(),
        };
        let args = vec!["install", "-y", "--allow-downgrades", package_target.as_str()];
        let (code, stdout, stderr) = apt_install(&args);
        if code == 0 {
            changes.push(format!("apt-get installed {}", package_target));
            return apply_result(
                "success",
                changes,
                util::tail_lines(&stdout, 10),
                fixed_value,
                patch_id.clone(),
            );
        }
        changes.push(format!("apt-get install {} failed", package_target));
        changes.extend(util::tail_lines(&stderr, 10));
        return apply_result(
            "failed",
            changes,
            util::tail_lines(&stderr, 10),
            fixed_value,
            patch_id.clone(),
        );
    }

    if target == LAB_PACKAGE_TARGET && Path::new(LAB_PACKAGE_REPO).is_dir() {
        let deb = format!("{}/{}_2.0_all.deb", LAB_PACKAGE_REPO, target);
        let args = vec!["install", "-y", deb.as_str()];
        let (code, stdout, stderr) = apt_install(&args);
        if code == 0 {
            changes.push(format!("apt-get installed {}", deb));
            return apply_result(
                "success",
                changes,
                util::tail_lines(&stdout, 10),
                fixed_value,
                patch_id.clone(),
            );
        }
        changes.push(format!("apt-get install {} failed", deb));
        changes.extend(util::tail_lines(&stderr, 10));
        return apply_result(
            "failed",
            changes,
            util::tail_lines(&stderr, 10),
            fixed_value,
            patch_id.clone(),
        );
    }

    let update_args = vec!["update", "-qq"];
    let (code, _, stderr) = apt_install(&update_args);
    if code != 0 {
        changes.push("apt-get update failed".to_string());
        changes.extend(util::tail_lines(&stderr, 10));
        return apply_result(
            "failed",
            changes,
            util::tail_lines(&stderr, 10),
            fixed_value,
            patch_id.clone(),
        );
    }
    changes.push("apt-get update completed".to_string());
    let args = vec!["install", "-y", "--only-upgrade", target];
    let (code, stdout, stderr) = apt_install(&args);
    if code == 0 {
        changes.push(format!("apt-get upgraded {}", target));
        apply_result(
            "success",
            changes,
            util::tail_lines(&stdout, 10),
            fixed_value,
            patch_id.clone(),
        )
    } else {
        changes.push(format!("apt-get upgrade {} failed", target));
        changes.extend(util::tail_lines(&stderr, 10));
        apply_result(
            "failed",
            changes,
            util::tail_lines(&stderr, 10),
            fixed_value,
            patch_id.clone(),
        )
    }
}

fn simulated_update_lines(scope: &str) -> Vec<String> {
    let args = if scope == "all" {
        vec!["dist-upgrade", "-s"]
    } else {
        vec!["upgrade", "-s"]
    };
    let output = util::run_env("apt-get", &args, "DEBIAN_FRONTEND", "noninteractive");
    let text = match output {
        Some(output) => format!(
            "{}\n{}",
            util::stdout_text(&output),
            util::stderr_text(&output)
        ),
        None => String::new(),
    };
    text.lines()
        .map(str::trim)
        .filter(|line| {
            line.starts_with("Inst ") || line.starts_with("Remv ") || line.starts_with("Conf ")
        })
        .take(10)
        .map(str::to_string)
        .collect()
}

fn apt_install(args: &[&str]) -> (i32, String, String) {
    match util::run_env("apt-get", args, "DEBIAN_FRONTEND", "noninteractive") {
        Some(output) => (
            util::exit_code(&output),
            util::stdout_text(&output),
            util::stderr_text(&output),
        ),
        None => (-1, String::new(), String::new()),
    }
}

fn real_available() -> bool {
    Path::new("/usr/bin/apt-get").exists()
}

fn safe_token(value: &str) -> bool {
    let mut characters = value.chars();
    match characters.next() {
        Some(first) if first.is_ascii_alphanumeric() => characters
            .all(|character| character.is_ascii_alphanumeric() || "+.-_:".contains(character)),
        _ => false,
    }
}

fn package_allowlist() -> Vec<String> {
    env_or(
        "PATCH_PACKAGE_ALLOWLIST",
        "safe-endpoint-lab-patch,xz-utils,libwebp7,openssh-server,nginx,curl",
    )
    .split(',')
    .map(str::trim)
    .filter(|value| !value.is_empty())
    .map(str::to_string)
    .collect()
}

fn package_allowed(package: &str) -> bool {
    package_allowlist().iter().any(|value| value == package)
}

fn package_version(package: &str) -> Option<String> {
    let output = util::run("dpkg-query", &["-W", "-f=${Version}", package]);
    if output.is_empty() {
        None
    } else {
        Some(output)
    }
}

fn reset_lab_package() {
    let deb = format!("{}/{}_1.0_all.deb", LAB_PACKAGE_REPO, LAB_PACKAGE_TARGET);
    if !Path::new(&deb).is_file() {
        return;
    }
    let args = vec!["install", "-y", "--allow-downgrades", deb.as_str()];
    let _ = apt_install(&args);
}

fn run_precheck(mode: &str, package: &str, use_requested: bool) -> Value {
    let checks = json!({
        "disk_space_ok": disk_space_ok(),
        "services_healthy": service_active("nginx"),
        "reboot_required": reboot_ok(),
        "package_allowed": mode == "simulate" || use_requested || package_allowed(package),
        "package_present": mode == "simulate" || package_version(package).is_some()
    });
    let passed = checks
        .as_object()
        .map(|object| object.values().all(|value| value.as_bool() == Some(true)))
        .unwrap_or(false);
    json!({"checks": checks, "passed": passed})
}

fn disk_space_ok() -> bool {
    let output = util::run("df", &["-h", "/"]);
    match util::df_data_line(&output) {
        Some(fields) => fields[4]
            .trim_end_matches('%')
            .parse::<u32>()
            .map(|percent| percent < 90)
            .unwrap_or(true),
        None => true,
    }
}

fn reboot_ok() -> bool {
    let output = util::run("dmesg", &[]);
    !output.to_lowercase().contains("reboot")
}

fn service_active(service: &str) -> bool {
    let systemd = util::read_file("/proc/1/comm")
        .map(|value| value.trim() == "systemd")
        .unwrap_or(false);
    if systemd {
        command_succeeded("systemctl", &["is-active", "--quiet", service])
    } else if service == "nginx" {
        command_succeeded("pgrep", &["-x", "nginx"])
    } else {
        true
    }
}

fn command_succeeded(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

fn health_check() -> Value {
    let injected = std::env::var("PATCH_INJECT_FAILURE").unwrap_or_default() == "1";
    json!({
        "passed": service_active("nginx") && !injected,
        "injected_failure": injected
    })
}

fn rollback(snapshot: &Value) -> Value {
    let mut restored = Vec::new();
    let mut errors = Vec::new();
    let method = snapshot.get("method").cloned().unwrap_or(Value::Null);
    let mode = as_string(snapshot.get("mode")).unwrap_or_else(|| "simulate".to_string());

    // Snapshots only ever describe the agent's own state files. Ignoring any
    // caller-supplied path prevents rollback from becoming an arbitrary
    // root-owned file write/delete primitive.
    restore_state(
        PATCH_STATE_FILE,
        snapshot.get("exists").and_then(Value::as_bool).unwrap_or(false),
        snapshot.get("content"),
        "state file",
        &mut restored,
        &mut errors,
    );

    let hotpatch = snapshot
        .get("hotpatch")
        .or_else(|| snapshot.get("hotpatch_state"))
        .filter(|value| value.is_object());
    if let Some(hotpatch) = hotpatch {
        restore_state(
            HOTPATCH_STATE_FILE,
            hotpatch.get("exists").and_then(Value::as_bool).unwrap_or(false),
            hotpatch.get("content"),
            "hotpatch state file",
            &mut restored,
            &mut errors,
        );
    } else {
        restore_state(
            HOTPATCH_STATE_FILE,
            snapshot
                .get("hotpatch_exists")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            snapshot.get("hotpatch_content"),
            "hotpatch state file",
            &mut restored,
            &mut errors,
        );
    }

    if mode == "real" && method.as_str() != Some("hot_patch") {
        let package = as_string(snapshot.get("package"))
            .or_else(|| as_string(snapshot.get("requested_package")));
        if let Some(package) = package {
            let before = as_string(snapshot.get("package_version_before"))
                .or_else(|| as_string(snapshot.get("version_before")));
            if !safe_token(&package) || !package_allowed(&package) {
                errors.push(format!("package rollback refused: {} is not allowlisted", package));
            } else {
                match before {
                    Some(before) if safe_token(&before) => {
                        let deb = format!("{}/{}_{}_all.deb", LAB_PACKAGE_REPO, package, before);
                        let package_target = format!("{}={}", package, before);
                        let use_deb = package == LAB_PACKAGE_TARGET && Path::new(&deb).is_file();
                        let args: Vec<&str> = if use_deb {
                            vec!["install", "-y", "--allow-downgrades", deb.as_str()]
                        } else {
                            vec!["install", "-y", "--allow-downgrades", package_target.as_str()]
                        };
                        let (code, _, stderr) = apt_install(&args);
                        let restored_version = package_version(&package);
                        if code == 0 && restored_version.as_deref() == Some(before.as_str()) {
                            restored.push(format!("package:{}={}", package, before));
                        } else {
                            errors.push(format!(
                                "package downgrade: rc={} version={} {}",
                                code,
                                restored_version.unwrap_or_else(|| "unknown".to_string()),
                                util::tail_lines(&stderr, 1).join(" ")
                            ));
                        }
                    }
                    Some(_) => errors.push("package rollback refused: invalid version".to_string()),
                    None => restored.push(format!("package:{}=unknown", package)),
                }
            }
        }
    }

    json!({
        "status": if errors.is_empty() { "completed" } else { "failed" },
        "files_restored": restored,
        "errors": errors,
        "method": method
    })
}

fn restore_state(
    path: &str,
    exists: bool,
    content: Option<&Value>,
    label: &str,
    restored: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    if path != PATCH_STATE_FILE && path != HOTPATCH_STATE_FILE {
        errors.push(format!("{}: path is not agent-owned state", label));
        return;
    }
    if exists {
        let text = match content {
            Some(Value::String(value)) => value.clone(),
            Some(value) => value.to_string(),
            None => String::new(),
        };
        match util::write_file(path, &text) {
            Ok(()) => restored.push(path.to_string()),
            Err(error) => errors.push(format!("{}: {}", label, error)),
        }
    } else if util::file_exists(path) {
        match util::remove_file_if_present(path) {
            Ok(true) => restored.push(path.to_string()),
            Ok(false) => {}
            Err(error) => errors.push(format!("{}: {}", label, error)),
        }
    }
}
