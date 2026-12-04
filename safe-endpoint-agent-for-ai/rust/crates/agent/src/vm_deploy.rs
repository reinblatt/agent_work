use anyhow::{anyhow, Result};
use safe_endpoint_shared::shell_quote;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub fn installer_script(control_plane_url: &str, enrollment_token: &str, agent_id: &str) -> String {
    format!(
        "#!/bin/sh\nset -eu\numask 077\n\
mkdir -p /etc/safe-endpoint /opt/safe-endpoint\n\
printf 'CONTROL_PLANE_URL=%s\\nENROLLMENT_TOKEN=%s\\nAGENT_ID=%s\\nREQUESTS_CA_BUNDLE=%s\\n' {url} {token} {id} '/etc/safe-endpoint/ca.crt' \
  > /etc/safe-endpoint/agent.env\n\
chmod 0600 /etc/safe-endpoint/agent.env\n\
install -m 0755 agent /usr/local/bin/safe-endpoint-agent\n\
if command -v systemctl >/dev/null 2>&1; then\n\
  cat > /etc/systemd/system/safe-endpoint-agent.service <<'UNIT'\n\
[Unit]\nDescription=Safe Endpoint Agent\nAfter=network-online.target\nWants=network-online.target\n\
[Service]\nType=simple\nEnvironmentFile=/etc/safe-endpoint/agent.env\nExecStart=/usr/local/bin/safe-endpoint-agent\nRestart=always\nRestartSec=5\n\
[Install]\nWantedBy=multi-user.target\n\
UNIT\n\
  systemctl daemon-reload\n\
  systemctl enable --now safe-endpoint-agent\n\
else\n\
  nohup /usr/local/bin/safe-endpoint-agent >/var/log/safe-endpoint-agent.log 2>&1 &\n\
fi\n",
        url = shell_quote(control_plane_url),
        token = shell_quote(enrollment_token),
        id = shell_quote(agent_id),
    )
}

/// Validates that a value is a legitimate hostname or IP suitable for SSH/agent connections.
/// Rejects URLs with schemes, shell metacharacters, and path traversal patterns.
fn valid_target(value: &str) -> bool {
    if value.is_empty() || value.len() > 255 {
        return false;
    }
    // Reject bare URLs with schemes
    if value.starts_with("http://") || value.starts_with("https://")
        || value.starts_with("file://") || value.starts_with("ftp://")
    {
        return false;
    }
    // Reject shell metacharacters and path traversal
    if value.contains("..") || value.contains('`') || value.contains(';')
        || value.contains('|') || value.contains('&') || value.contains('$')
        || value.contains('>') || value.contains('<')
        || value.contains('(') || value.contains(')')
    {
        return false;
    }
    // Allow: alphanumeric, dots, hyphens, underscores, colons, brackets (for IPv6)
    // Reject anything else
    value.chars().all(|character| {
        character.is_ascii_alphanumeric()
            || matches!(character, '.' | '-' | '_' | ':' | '[' | ']')
    })
}

fn ssh_command(address: &str, user: &str, key_path: Option<&str>, script: &str) -> Result<String> {
    if !valid_target(address) || !valid_target(user) {
        return Err(anyhow!("invalid ssh address or user"));
    }
    let mut command = Command::new("ssh");
    command
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("ConnectTimeout=15")
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new");
    if let Some(key) = key_path.filter(|value| !value.is_empty()) {
        if !Path::new(key).is_absolute() || !Path::new(key).is_file() {
            return Err(anyhow!("ssh key path must be an existing absolute file"));
        }
        command.arg("-i").arg(key);
    }
    command
        .arg("--")
        .arg(format!("{}@{}", user, address))
        .arg("sh -s");
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    if !output.status.success() {
        return Err(anyhow!("ssh exited {}: {}", output.status, stderr));
    }
    Ok(format!("{}\n{}", stdout, stderr).trim().to_string())
}

pub fn deploy_remote(
    address: &str,
    user: &str,
    key_path: Option<&str>,
    control_plane_url: &str,
    enrollment_token: &str,
    agent_id: &str,
    dry_run: bool,
) -> Result<Value> {
    let script = installer_script(control_plane_url, enrollment_token, agent_id);
    if dry_run {
        return Ok(json!({
            "status": "dry-run",
            "address": address,
            "script": script
        }));
    }
    let output = ssh_command(address, user, key_path, &script)?;
    Ok(json!({
        "status": "deployed",
        "address": address,
        "output": output
    }))
}

pub fn install_local(
    control_plane_url: &str,
    enrollment_token: &str,
    agent_id: &str,
    output_dir: &str,
) -> Result<PathBuf> {
    let directory = Path::new(output_dir);
    fs::create_dir_all(directory)?;
    let script_path = directory.join("install-agent.sh");
    let script = installer_script(control_plane_url, enrollment_token, agent_id);
    fs::write(&script_path, format!("{}\n", script))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(script_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installer_script_is_complete() {
        let script = installer_script("https://cp:8443", "token", "agent-1");
        assert!(script.starts_with("#!/bin/sh"));
        assert!(script.contains("systemctl enable --now safe-endpoint-agent"));
        assert!(script.contains("chmod 0600 /etc/safe-endpoint/agent.env"));
    }

    #[test]
    fn dry_run_reports_target() {
        let outcome = deploy_remote(
            "vm.example",
            "root",
            None,
            "https://cp:8443",
            "token",
            "agent-1",
            true,
        )
        .unwrap();
        assert_eq!(outcome.get("status"), Some(&json!("dry-run")));
        assert_eq!(outcome.get("address"), Some(&json!("vm.example")));
    }
}
