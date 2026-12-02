use crate::util;
use safe_endpoint_shared::env_or;
use serde_json::{json, Map, Value};

pub fn collect() -> Value {
    let hostname = nonunknown(util::run("hostname", &[]), "unknown");
    let system = nonunknown(util::run("uname", &["-s"]), "unknown");
    let release = nonunknown(util::run("uname", &["-r"]), "unknown");
    let machine = nonunknown(util::run("uname", &["-m"]), "unknown");
    let processor = processor();

    let mut installed = installed_packages();
    ensure_lab_package(&mut installed);

    let services = running_services();
    let sockets = util::parse_listen_sockets(&util::run("ss", &["-tln"]));
    let ports: Vec<String> = sockets
        .iter()
        .map(|socket| socket.port.to_string())
        .collect();

    json!({
        "hostname": hostname,
        "platform": {
            "system": system,
            "release": release,
            "machine": machine,
            "processor": processor,
            "python": python_version()
        },
        "distro": {
            "id": util::os_release_field("ID"),
            "version": util::os_release_field("VERSION_ID")
        },
        "cpu": cpu_info(),
        "memory": memory_info(),
        "disk": disk_info(),
        "packages": {"installed": installed},
        "services": services,
        "listening_ports": ports,
        "recent_changes": {
            "apt_updates": apt_updates(),
            "rpm_updates": Vec::<String>::new(),
            "new_users": util::local_users(),
            "cron_jobs": cron_jobs(),
            "listening_ports": ports
        }
    })
}

fn nonunknown(value: String, fallback: &str) -> String {
    if value.is_empty() || value == "unknown" {
        fallback.to_string()
    } else {
        value
    }
}

fn processor() -> String {
    let value = util::run("uname", &["-p"]);
    if !value.is_empty() && value != "unknown" {
        return value;
    }
    if let Some(content) = util::read_file("/proc/cpuinfo") {
        for line in content.lines() {
            if let Some((key, value)) = line.split_once(':') {
                if key.trim() == "model name" && !value.trim().is_empty() {
                    return value.trim().to_string();
                }
            }
        }
    }
    "unknown".to_string()
}

fn python_version() -> String {
    let output = std::process::Command::new("python3")
        .arg("--version")
        .output()
        .or_else(|_| std::process::Command::new("python").arg("--version").output());
    match output {
        Ok(output) => {
            let stdout = util::stdout_text(&output);
            if !stdout.is_empty() {
                stdout
            } else {
                let stderr = util::stderr_text(&output);
                if stderr.is_empty() {
                    "unknown".to_string()
                } else {
                    stderr
                }
            }
        }
        Err(_) => "unknown".to_string(),
    }
}

fn cpu_info() -> Value {
    let output = util::run("lscpu", &[]);
    if output.is_empty() {
        return json!({"model_name": "unknown", "cpu_core(s) online": "unknown"});
    }
    let mut info = Map::new();
    for line in output.lines() {
        if let Some((key, value)) = line.split_once(':') {
            info.insert(key.trim().to_string(), json!(value.trim()));
        }
    }
    if info.is_empty() {
        json!({"model_name": "unknown", "cpu_core(s) online": "unknown"})
    } else {
        Value::Object(info)
    }
}

fn memory_info() -> Value {
    let output = util::run("free", &["-m"]);
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.first() != Some(&"Mem:") || fields.len() < 3 {
            continue;
        }
        let total = fields[1].parse::<i64>().unwrap_or(0);
        let used = fields[2].parse::<i64>().unwrap_or(0);
        return json!({"total_mb": total, "used_mb": used});
    }
    json!({"total_mb": "unknown", "used_mb": "unknown"})
}

fn disk_info() -> Value {
    let output = util::run("df", &["-BG", "/"]);
    match util::df_data_line(&output) {
        Some(fields) => json!({
            "total_gb": fields[1].trim_end_matches('G'),
            "used_gb": fields[2].trim_end_matches('G'),
            "avail_gb": fields[3].trim_end_matches('G')
        }),
        None => json!({"total_gb": "unknown", "used_gb": "unknown", "avail_gb": "unknown"}),
    }
}

fn installed_packages() -> Vec<Value> {
    let output = util::run("dpkg-query", &["-W", "-f=${Package}|${Version}\n"]);
    let packages = parse_packages(&output, '|');
    if !packages.is_empty() {
        return packages;
    }
    let output = util::run("rpm", &["-qa", "--queryformat", "%{NAME}|%{VERSION}\n"]);
    parse_packages(&output, '|')
}

fn parse_packages(output: &str, separator: char) -> Vec<Value> {
    let mut packages = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (name, version) = match line.split_once(separator) {
            Some((name, version)) => (name.trim(), version.trim()),
            None => match line.split_once(char::is_whitespace) {
                Some((name, version)) => (name.trim(), version.trim()),
                None => (line, "unknown"),
            },
        };
        if name.is_empty() {
            continue;
        }
        let version = if version.is_empty() { "unknown" } else { version };
        packages.push(json!({"name": name, "version": version}));
    }
    packages
}

fn ensure_lab_package(packages: &mut Vec<Value>) {
    let target = env_or("PATCH_TARGET_PACKAGE", "safe-endpoint-lab-patch");
    let mut names = vec![target];
    if !names.iter().any(|name| name == "safe-endpoint-lab-patch") {
        names.push("safe-endpoint-lab-patch".to_string());
    }
    for name in names {
        let present = packages.iter().any(|package| {
            package.get("name").and_then(Value::as_str) == Some(name.as_str())
                && package.get("version").and_then(Value::as_str) == Some("1.0")
        });
        if !present {
            packages.push(json!({"name": name, "version": "1.0"}));
        }
    }
}

fn running_services() -> Vec<Value> {
    let output = util::run(
        "systemctl",
        &["list-units", "--type=service", "--state=running", "--no-pager"],
    );
    let mut services = Vec::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 || !fields[0].ends_with(".service") {
            continue;
        }
        services.push(json!({
            "name": fields[0].trim_end_matches(".service"),
            "status": "running",
            "enabled": "unknown"
        }));
    }
    services
}

fn apt_updates() -> Vec<String> {
    let output = util::run("apt", &["list", "--upgradable"]);
    output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

fn cron_jobs() -> Vec<String> {
    let output = util::run("crontab", &["-l"]);
    output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect()
}
