use js_sys::encode_uri_component;
use serde_json::{json, Map, Value};
use std::cell::RefCell;
use std::collections::HashMap;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{spawn_local, JsFuture};
use web_sys::{
    Document, Element, Headers, HtmlInputElement, MouseEvent, Request, RequestInit, Response,
    Storage, Url, Window,
};

const API_KEY_KEY: &str = "safe-endpoint-api-key";
const THEME_KEY: &str = "safe-endpoint-theme";
const NULL_VALUE: Value = Value::Null;

const CSS: &str = r#"
:root { color-scheme: dark; --bg:#0b1020; --panel:#121a2e; --panel-2:#18223a; --text:#e8edf7; --muted:#9aa7c2; --accent:#6ea8fe; --border:#26324d; --danger:#ff8f8f; }
:root[data-theme="light"] { color-scheme: light; --bg:#f4f7fc; --panel:#ffffff; --panel-2:#f0f4fb; --text:#15213a; --muted:#5c6a86; --accent:#2563eb; --border:#dbe3f0; --danger:#b42318; }
@media (prefers-color-scheme: light) { :root:not([data-theme]) { color-scheme: light; --bg:#f4f7fc; --panel:#ffffff; --panel-2:#f0f4fb; --text:#15213a; --muted:#5c6a86; --accent:#2563eb; --border:#dbe3f0; --danger:#b42318; } }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif; }
button,input { font:inherit; }
.shell { display:flex; min-height:100vh; }
.sidebar { width:224px; flex:0 0 224px; background:var(--panel); border-right:1px solid var(--border); padding:20px 14px; display:flex; flex-direction:column; gap:6px; }
.brand { display:flex; align-items:center; gap:10px; font-weight:700; font-size:16px; padding:6px 8px 18px; }
.brand-dot { width:10px; height:10px; border-radius:50%; background:var(--accent); box-shadow:0 0 0 4px color-mix(in srgb,var(--accent) 20%,transparent); }
.nav-label { color:var(--muted); font-size:11px; letter-spacing:.12em; text-transform:uppercase; padding:8px; }
.nav-btn,.chip,.btn { cursor:pointer; border:1px solid var(--border); background:var(--panel-2); color:var(--text); border-radius:8px; padding:8px 12px; }
.nav-btn { text-align:left; width:100%; }
.nav-btn:hover,.chip:hover,.btn:hover { border-color:var(--accent); }
.nav-btn.active { background:color-mix(in srgb,var(--accent) 18%,var(--panel-2)); border-color:var(--accent); color:var(--accent); }
.sidebar-foot { margin-top:auto; color:var(--muted); font-size:12px; padding:8px; }
.main { flex:1; min-width:0; }
.topbar { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; padding:14px 24px; background:var(--panel); border-bottom:1px solid var(--border); }
.topbar-title { font-size:18px; font-weight:700; }
.topbar-tools { display:flex; flex-wrap:wrap; align-items:center; gap:8px; }
.label { color:var(--muted); font-size:12px; }
.status { font-size:12px; font-weight:600; border:1px solid var(--border); border-radius:999px; padding:4px 10px; }
.content { padding:24px; }
.section { display:none; }
.section.active { display:block; }
.hero { background:linear-gradient(135deg,color-mix(in srgb,var(--accent) 16%,var(--panel)),var(--panel)); border:1px solid var(--border); border-radius:14px; padding:26px; margin-bottom:20px; }
.hero h1 { margin:0 0 8px; font-size:26px; }
.hero p { margin:0; color:var(--muted); }
h2 { font-size:18px; margin:26px 0 12px; }
.grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:14px; }
.card { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:16px; }
.card-label { color:var(--muted); font-size:12px; }
.card-value { font-size:22px; font-weight:700; margin-top:6px; word-break:break-word; }
.table-wrap { overflow:auto; border:1px solid var(--border); border-radius:12px; background:var(--panel); }
table { width:100%; border-collapse:collapse; font-size:13px; }
th,td { text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); vertical-align:top; }
th { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.06em; white-space:nowrap; }
tr:last-child td { border-bottom:0; }
.empty { color:var(--muted); }
.btn.primary { background:var(--accent); border-color:var(--accent); color:#fff; font-weight:600; }
.btn.secondary { background:transparent; }
.btn.small { padding:4px 9px; font-size:12px; }
.field { display:flex; align-items:center; gap:8px; margin:10px 0 14px; }
.field input { background:var(--panel-2); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:8px 10px; min-width:260px; }
.gate { position:fixed; inset:0; display:flex; align-items:center; justify-content:center; background:rgba(4,8,18,.76); z-index:10; padding:20px; }
.gate.hidden { display:none; }
.gate-card { width:min(420px,100%); background:var(--panel); border:1px solid var(--border); border-radius:16px; padding:26px; box-shadow:0 20px 60px rgba(0,0,0,.35); }
.gate-card h1 { margin:0 0 8px; font-size:22px; }
.gate-card p { margin:0 0 18px; color:var(--muted); }
.gate-card input { width:100%; background:var(--panel-2); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:10px 12px; }
.gate-actions { display:flex; justify-content:flex-end; gap:10px; margin-top:18px; }
"#;

const SHELL: &str = r#"
<div class="shell">
  <aside class="sidebar">
    <div class="brand"><span class="brand-dot"></span><span>Safe Endpoint</span></div>
    <div class="nav-label">Operations</div>
    <nav>
      <button id="nav-overview" class="nav-btn active" data-action="nav" data-id="overview">Overview</button>
      <button id="nav-approvals" class="nav-btn" data-action="nav" data-id="approvals">Approvals</button>
      <button id="nav-agents" class="nav-btn" data-action="nav" data-id="agents">Agents</button>
      <button id="nav-vulnerabilities" class="nav-btn" data-action="nav" data-id="vulnerabilities">Vulnerabilities</button>
      <button id="nav-shirudo" class="nav-btn" data-action="nav" data-id="shirudo">Shirudo</button>
      <button id="nav-jobs" class="nav-btn" data-action="nav" data-id="jobs">Jobs</button>
      <button id="nav-audit" class="nav-btn" data-action="nav" data-id="audit">Audit</button>
    </nav>
    <div class="sidebar-foot">Operator console</div>
  </aside>
  <div class="main">
    <header class="topbar">
      <div class="topbar-title">Control plane</div>
      <div class="topbar-tools">
        <span class="label">Color theme</span>
        <button class="chip" data-action="theme" data-id="light">Light</button>
        <button class="chip" data-action="theme" data-id="dark">Dark</button>
        <button class="chip" data-action="theme" data-id="system">System</button>
        <button class="chip" data-action="change-key">Change key</button>
        <button class="chip" data-action="refresh">Refresh</button>
        <span id="connection-status" class="status">Disconnected</span>
      </div>
    </header>
    <main class="content">
      <section id="section-overview" class="section active"></section>
      <section id="section-approvals" class="section"></section>
      <section id="section-agents" class="section"></section>
      <section id="section-vulnerabilities" class="section"></section>
      <section id="section-shirudo" class="section"></section>
      <section id="section-jobs" class="section"></section>
      <section id="section-audit" class="section"></section>
    </main>
  </div>
</div>
<div id="auth-gate" class="gate">
  <div class="gate-card">
    <h1>Connect to the control plane</h1>
    <p id="auth-message">Enter the operator API key to continue.</p>
    <input id="api-key-input" type="password" autocomplete="off" placeholder="Operator API key" />
    <div class="gate-actions">
      <button class="btn secondary" data-action="gate-cancel">Cancel</button>
      <button class="btn primary" data-action="gate-connect">Connect</button>
    </div>
  </div>
</div>
"#;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Overview,
    Approvals,
    Agents,
    Vulnerabilities,
    Shirudo,
    Jobs,
    Audit,
}

impl Section {
    fn key(self) -> &'static str {
        match self {
            Section::Overview => "overview",
            Section::Approvals => "approvals",
            Section::Agents => "agents",
            Section::Vulnerabilities => "vulnerabilities",
            Section::Shirudo => "shirudo",
            Section::Jobs => "jobs",
            Section::Audit => "audit",
        }
    }

    fn all() -> [Section; 7] {
        [
            Section::Overview,
            Section::Approvals,
            Section::Agents,
            Section::Vulnerabilities,
            Section::Shirudo,
            Section::Jobs,
            Section::Audit,
        ]
    }
}

struct AppState {
    section: Section,
    api_key: Option<String>,
    status: String,
    data: HashMap<String, Value>,
}

impl AppState {
    fn new() -> Self {
        Self {
            section: Section::Overview,
            api_key: None,
            status: "Disconnected".to_string(),
            data: HashMap::new(),
        }
    }
}

thread_local! {
    static APP: RefCell<AppState> = RefCell::new(AppState::new());
    static BUSY: RefCell<bool> = const { RefCell::new(false) };
}

#[wasm_bindgen(start)]
pub fn start() {
    if let Err(error) = boot() {
        let message = error
            .as_string()
            .unwrap_or_else(|| "console failed".to_string());
        if let Some(body) = document().and_then(|doc| doc.body()) {
            body.set_text_content(Some(&message));
        }
    }
}

fn document() -> Option<Document> {
    web_sys::window()?.document()
}

fn session_storage() -> Option<Storage> {
    web_sys::window()?.session_storage().ok().flatten()
}

fn local_storage() -> Option<Storage> {
    web_sys::window()?.local_storage().ok().flatten()
}

fn stored(storage: Option<Storage>, key: &str) -> Option<String> {
    storage?
        .get_item(key)
        .ok()
        .flatten()
        .filter(|value| !value.is_empty())
}

fn store(storage: Option<Storage>, key: &str, value: &str) {
    if let Some(storage) = storage {
        let _ = storage.set_item(key, value);
    }
}

fn api_key() -> Option<String> {
    APP.with(|app| app.borrow().api_key.clone())
        .or_else(|| stored(session_storage(), API_KEY_KEY))
}

fn boot() -> Result<(), JsValue> {
    let window = web_sys::window().ok_or_else(|| JsValue::from_str("window unavailable"))?;
    let doc = window
        .document()
        .ok_or_else(|| JsValue::from_str("document unavailable"))?;
    inject_css(&doc);
    build_shell(&doc)?;
    attach_click(&doc)?;
    init_theme(&doc);
    let key = stored(session_storage(), API_KEY_KEY);
    APP.with(|app| app.borrow_mut().api_key = key.clone());
    if key.is_some() {
        hide_gate();
        set_status("Connecting…");
        spawn_local(refresh());
    } else {
        show_gate();
        set_status("Disconnected");
    }
    install_poller(&window)?;
    Ok(())
}

fn inject_css(doc: &Document) {
    if let Some(body) = doc.body() {
        let style = doc.create_element("style").map(|el| {
            el.set_text_content(Some(CSS));
            el
        });
        if let Ok(style) = style {
            let _ = body.append_child(&style);
        }
    }
}

fn build_shell(doc: &Document) -> Result<(), JsValue> {
    let mount = match doc.get_element_by_id("app") {
        Some(element) => element,
        None => {
            let element = doc.create_element("div")?;
            element.set_id("app");
            let body = doc
                .body()
                .ok_or_else(|| JsValue::from_str("body unavailable"))?;
            body.append_child(&element)?;
            element
        }
    };
    mount.set_inner_html(SHELL);
    Ok(())
}

fn install_poller(window: &Window) -> Result<(), JsValue> {
    let callback = Closure::wrap(Box::new(|| {
        if api_key().is_some() {
            spawn_local(refresh());
        }
    }) as Box<dyn FnMut()>);
    window.set_interval_with_callback_and_timeout_and_arguments_0(
        callback.as_ref().unchecked_ref(),
        5000,
    )?;
    callback.forget();
    Ok(())
}

fn attach_click(doc: &Document) -> Result<(), JsValue> {
    let mount = doc
        .get_element_by_id("app")
        .ok_or_else(|| JsValue::from_str("app unavailable"))?;
    let callback = Closure::wrap(Box::new(on_click) as Box<dyn FnMut(MouseEvent)>);
    mount.add_event_listener_with_callback("click", callback.as_ref().unchecked_ref())?;
    callback.forget();
    Ok(())
}

fn on_click(event: MouseEvent) {
    let Some(target) = event
        .target()
        .and_then(|target| target.dyn_into::<Element>().ok())
    else {
        return;
    };
    let Some(element) = closest_action(&target) else {
        return;
    };
    let action = element.get_attribute("data-action").unwrap_or_default();
    let id = element.get_attribute("data-id").unwrap_or_default();
    let extra = element.get_attribute("data-extra").unwrap_or_default();
    match action.as_str() {
        "nav" => {
            if let Some(section) = Section::all().into_iter().find(|item| item.key() == id) {
                set_section(section);
            }
        }
        "theme" => set_theme(&id),
        "refresh" => {
            spawn_local(refresh());
        }
        "change-key" => open_gate(),
        "gate-cancel" => {
            hide_gate();
            set_status("Disconnected");
        }
        "gate-connect" => connect(),
        "approve" => {
            spawn_local(approve(id));
        }
        "apply" => {
            let asset = input_value("patch-asset");
            spawn_local(call_mcp("apply_patch".to_string(), id, asset, String::new()));
        }
        "rollback" => {
            let asset = input_value("patch-asset");
            spawn_local(call_mcp(
                "rollback_patch".to_string(),
                id,
                asset,
                extra,
            ));
        }
        "deploy" => {
            let asset = input_value("shirudo-asset");
            spawn_local(call_mcp("deploy_upatch".to_string(), id, asset, String::new()));
        }
        _ => {}
    }
}

fn closest_action(element: &Element) -> Option<Element> {
    let mut current = Some(element.clone());
    while let Some(node) = current {
        if node.has_attribute("data-action") {
            return Some(node);
        }
        current = node.parent_element();
    }
    None
}

fn input_value(id: &str) -> String {
    document()
        .and_then(|doc| doc.get_element_by_id(id))
        .and_then(|element| element.dyn_into::<HtmlInputElement>().ok())
        .map(|input| input.value().trim().to_string())
        .unwrap_or_default()
}

fn set_text(id: &str, text: &str) {
    if let Some(element) = document().and_then(|doc| doc.get_element_by_id(id)) {
        element.set_text_content(Some(text));
    }
}

fn set_hidden(id: &str, hidden: bool) {
    if let Some(element) = document().and_then(|doc| doc.get_element_by_id(id)) {
        if hidden {
            let _ = element.class_list().add_1("hidden");
        } else {
            let _ = element.class_list().remove_1("hidden");
        }
    }
}

fn show_gate() {
    set_hidden("auth-gate", false);
}

fn hide_gate() {
    set_hidden("auth-gate", true);
}

fn open_gate() {
    if let Some(element) = document()
        .and_then(|doc| doc.get_element_by_id("api-key-input"))
        .and_then(|element| element.dyn_into::<HtmlInputElement>().ok())
    {
        element.set_value(&api_key().unwrap_or_default());
    }
    set_text("auth-message", "Enter the operator API key to continue.");
    show_gate();
}

fn connect() {
    let key = input_value("api-key-input");
    if key.is_empty() {
        set_text("auth-message", "An API key is required.");
        return;
    }
    store(session_storage(), API_KEY_KEY, &key);
    APP.with(|app| app.borrow_mut().api_key = Some(key));
    set_text("auth-message", "Enter the operator API key to continue.");
    hide_gate();
    set_status("Connecting…");
    spawn_local(refresh());
}

fn set_status(status: &str) {
    APP.with(|app| app.borrow_mut().status = status.to_string());
    set_text("connection-status", status);
}

fn init_theme(doc: &Document) {
    let theme = stored(local_storage(), THEME_KEY).unwrap_or_else(|| "system".to_string());
    apply_theme(doc, &theme);
}

fn set_theme(theme: &str) {
    let value = if theme == "light" || theme == "dark" {
        theme
    } else {
        "system"
    };
    store(local_storage(), THEME_KEY, value);
    if let Some(doc) = document() {
        apply_theme(&doc, value);
    }
    render_content();
}

fn apply_theme(doc: &Document, theme: &str) {
    if let Some(root) = doc.document_element() {
        if theme == "system" {
            let _ = root.remove_attribute("data-theme");
        } else {
            let _ = root.set_attribute("data-theme", theme);
        }
    }
}

fn set_section(section: Section) {
    APP.with(|app| app.borrow_mut().section = section);
    for item in Section::all() {
        let active = item == section;
        if let Some(doc) = document() {
            if let Some(nav) = doc.get_element_by_id(&format!("nav-{}", item.key())) {
                if active {
                    let _ = nav.class_list().add_1("active");
                } else {
                    let _ = nav.class_list().remove_1("active");
                }
            }
            if let Some(panel) = doc.get_element_by_id(&format!("section-{}", item.key())) {
                if active {
                    let _ = panel.class_list().add_1("active");
                } else {
                    let _ = panel.class_list().remove_1("active");
                }
            }
        }
    }
    render_content();
}

fn esc(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for character in input.chars() {
        match character {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&#39;"),
            _ => output.push(character),
        }
    }
    output
}

fn display(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Null => "—".to_string(),
        Value::Array(_) | Value::Object(_) => value.to_string(),
    }
}

fn cell(value: &Value, keys: &[&str]) -> String {
    let found = keys
        .iter()
        .find_map(|key| value.get(key))
        .unwrap_or(&NULL_VALUE);
    let mut text = display(found);
    if text.chars().count() > 160 {
        text = format!("{}…", text.chars().take(160).collect::<String>());
    }
    esc(&text)
}

fn raw(value: &Value, keys: &[&str]) -> String {
    let found = keys
        .iter()
        .find_map(|key| value.get(key))
        .unwrap_or(&NULL_VALUE);
    found.as_str().unwrap_or_default().to_string()
}

fn items(value: Option<&Value>, keys: &[&str], id_key: &str) -> Vec<Value> {
    let Some(value) = value else {
        return Vec::new();
    };
    let candidate = keys.iter().find_map(|key| value.get(key)).unwrap_or(value);
    match candidate {
        Value::Array(array) => array.clone(),
        Value::Object(map) => map
            .iter()
            .map(|(id, item)| {
                let mut item = item.clone();
                if let Some(object) = item.as_object_mut() {
                    if !object.contains_key(id_key) {
                        object.insert(id_key.to_string(), Value::String(id.clone()));
                    }
                }
                item
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut html = String::from("<div class=\"table-wrap\"><table><thead><tr>");
    for header in headers {
        html.push_str(&format!("<th>{}</th>", esc(header)));
    }
    html.push_str("</tr></thead><tbody>");
    if rows.is_empty() {
        html.push_str(&format!(
            "<tr><td class=\"empty\" colspan=\"{}\">No records</td></tr>",
            headers.len().max(1)
        ));
    }
    for row in rows {
        html.push_str("<tr>");
        for column in row {
            html.push_str(&format!("<td>{}</td>", column));
        }
        html.push_str("</tr>");
    }
    html.push_str("</tbody></table></div>");
    html
}

fn card(label: &str, value: &str) -> String {
    format!(
        "<div class=\"card\"><div class=\"card-label\">{}</div><div class=\"card-value\">{}</div></div>",
        esc(label),
        esc(value)
    )
}

fn heading(title: &str) -> String {
    format!("<h2>{}</h2>", esc(title))
}

fn data_value<'a>(data: &'a HashMap<String, Value>, key: &str) -> Option<&'a Value> {
    data.get(key)
}

fn first_asset(data: &HashMap<String, Value>) -> String {
    let assets = items(data_value(data, "assets"), &["assets"], "agent_id");
    assets
        .first()
        .map(|asset| raw(asset, &["agent_id", "id"]))
        .unwrap_or_default()
}

fn render_overview(data: &HashMap<String, Value>) -> String {
    let approvals = items(data_value(data, "approvals"), &["jobs"], "id").len();
    let agents = items(data_value(data, "agents"), &["agents"], "agent_id").len();
    let vulnerabilities = items(
        data_value(data, "vulnerabilities"),
        &["vulnerabilities"],
        "cve_id",
    )
    .len();
    let jobs = items(data_value(data, "jobs"), &["jobs"], "id").len();
    let health = data_value(data, "health")
        .map(|value| cell(value, &["status"]))
        .unwrap_or_else(|| "—".to_string());
    let cards = format!(
        "{}{}{}{}{}",
        card("Control plane", &health),
        card("Waiting approval", &approvals.to_string()),
        card("Enrolled agents", &agents.to_string()),
        card("Open vulnerabilities", &vulnerabilities.to_string()),
        card("Recent jobs", &jobs.to_string())
    );
    format!(
        "<div class=\"hero\"><h1>Endpoint operations, without the raw shell.</h1><p>Review approvals, patch state, agent evidence, and audit history from one operator console.</p></div><div class=\"grid\">{}</div>",
        cards
    )
}

fn render_approvals(data: &HashMap<String, Value>) -> String {
    let approvals = items(data_value(data, "approvals"), &["jobs"], "id");
    let rows = approvals
        .iter()
        .map(|job| {
            let id = raw(job, &["id"]);
            vec![
                cell(job, &["id"]),
                cell(job, &["action"]),
                cell(job, &["agent_id", "asset_id"]),
                cell(job, &["status"]),
                format!(
                    "<button class=\"btn small\" data-action=\"approve\" data-id=\"{}\">Approve</button>",
                    esc(&id)
                ),
            ]
        })
        .collect::<Vec<_>>();
    format!(
        "{}{}",
        heading("Waiting on your approval"),
        table(&["Job", "Action", "Agent", "Status", "Action"], &rows)
    )
}

fn render_agents(data: &HashMap<String, Value>) -> String {
    let agents = items(data_value(data, "agents"), &["agents"], "agent_id");
    let rows = agents
        .iter()
        .map(|agent| {
            vec![
                cell(agent, &["agent_id"]),
                cell(agent, &["hostname"]),
                cell(agent, &["env"]),
                cell(agent, &["role"]),
                cell(agent, &["package_count"]),
                cell(agent, &["last_heartbeat"]),
            ]
        })
        .collect::<Vec<_>>();
    format!(
        "{}{}",
        heading("Enrolled agents"),
        table(
            &[
                "Agent",
                "Host",
                "Environment",
                "Role",
                "Packages",
                "Last heartbeat"
            ],
            &rows
        )
    )
}

fn render_vulnerabilities(data: &HashMap<String, Value>) -> String {
    let vulnerabilities = items(
        data_value(data, "vulnerabilities"),
        &["vulnerabilities"],
        "cve_id",
    );
    let rows = vulnerabilities
        .iter()
        .map(|item| {
            vec![
                cell(item, &["cve_id"]),
                cell(item, &["severity"]),
                cell(item, &["score"]),
                cell(item, &["cpe"]),
                cell(item, &["description"]),
            ]
        })
        .collect::<Vec<_>>();
    let mut html = format!(
        "{}{}",
        heading("Vulnerabilities"),
        table(&["CVE", "Severity", "Score", "CPE", "Description"], &rows)
    );
    let assets = items(data_value(data, "assets"), &["assets"], "agent_id");
    let by_asset = assets
        .iter()
        .take(3)
        .map(|asset| {
            let id = raw(asset, &["agent_id", "id"]);
            let key = format!("asset-vulns:{}", id);
            let count = data_value(data, &key)
                .map(|value| items(Some(value), &["vulnerabilities"], "cve_id").len())
                .unwrap_or(0);
            card(&format!("Asset {}", id), &count.to_string())
        })
        .collect::<String>();
    if !by_asset.is_empty() {
        html.push_str(&format!("<div class=\"grid\">{}</div>", by_asset));
    }
    let patches = items(data_value(data, "patches"), &["patches"], "patch_id");
    let jobs = items(data_value(data, "jobs"), &["jobs"], "id");
    let patch_rows = patches
        .iter()
        .map(|patch| {
            let id = raw(patch, &["patch_id"]);
            let rollback_job = jobs
                .iter()
                .find(|job| {
                    raw(job, &["action"]) == "apply_patch"
                        && raw(job, &["patch_id"]) == id
                        && raw(job, &["status"]) == "completed"
                })
                .map(|job| raw(job, &["id"]))
                .unwrap_or_default();
            vec![
                cell(patch, &["patch_id"]),
                cell(patch, &["cve_id"]),
                cell(patch, &["severity"]),
                cell(patch, &["hot_patch_available"]),
                cell(patch, &["reboot_required"]),
                cell(patch, &["package"]),
                format!(
                    "<button class=\"btn small\" data-action=\"apply\" data-id=\"{}\">Apply</button> <button class=\"btn small\" data-action=\"rollback\" data-id=\"{}\" data-extra=\"{}\">Rollback</button>",
                    esc(&id),
                    esc(&id),
                    esc(&rollback_job)
                ),
            ]
        })
        .collect::<Vec<_>>();
    html.push_str(&format!(
        "<div class=\"field\"><span class=\"label\">Asset ID</span><input id=\"patch-asset\" value=\"{}\" /></div>",
        esc(&first_asset(data))
    ));
    html.push_str(&heading("Patch catalog"));
    html.push_str(&table(
        &[
            "Patch",
            "CVE",
            "Severity",
            "Hot patch",
            "Reboot",
            "Package",
            "Actions",
        ],
        &patch_rows,
    ));
    html
}

fn render_shirudo(data: &HashMap<String, Value>) -> String {
    let upatches = items(data_value(data, "upatches"), &["upatches"], "upatch_id");
    let upatch_rows = upatches
        .iter()
        .map(|item| {
            let id = raw(item, &["upatch_id"]);
            vec![
                cell(item, &["upatch_id"]),
                cell(item, &["cve_id"]),
                cell(item, &["severity"]),
                cell(item, &["signature"]),
                format!(
                    "<button class=\"btn small\" data-action=\"deploy\" data-id=\"{}\">Deploy</button>",
                    esc(&id)
                ),
            ]
        })
        .collect::<Vec<_>>();
    let statuses = items(
        data_value(data, "shirudo_status"),
        &["statuses"],
        "asset_id",
    );
    let status_rows = statuses
        .iter()
        .map(|status| {
            vec![
                cell(status, &["asset_id"]),
                cell(status, &["enforcement"]),
                cell(status, &["loaded_upatches"]),
                cell(status, &["pcr"]),
                cell(status, &["last_update"]),
            ]
        })
        .collect::<Vec<_>>();
    let mut html = heading("Shirudo");
    html.push_str(
        "<div class=\"field\"><span class=\"label\">Asset ID</span><input id=\"shirudo-asset\" value=\"",
    );
    html.push_str(&esc(&first_asset(data)));
    html.push_str("\" /></div>");
    html.push_str(&heading("Signed upatch catalog"));
    html.push_str(&table(
        &["Upatch", "CVE", "Severity", "Signature", "Actions"],
        &upatch_rows,
    ));
    html.push_str(&heading("Target enforcement"));
    html.push_str(&table(
        &["Asset", "Enforcement", "Loaded upatches", "PCR", "Updated"],
        &status_rows,
    ));
    let assets = items(data_value(data, "assets"), &["assets"], "agent_id");
    let evidence_rows = assets
        .iter()
        .take(3)
        .filter_map(|asset| {
            let id = raw(asset, &["agent_id", "id"]);
            let key = format!("attestation:{}", id);
            let evidence = data_value(data, &key)?;
            Some(vec![
                cell(evidence, &["asset_id"]),
                cell(evidence, &["evidence_type"]),
                cell(evidence, &["verified"]),
                cell(evidence, &["measurement"]),
                cell(evidence, &["loaded_upatches"]),
            ])
        })
        .collect::<Vec<_>>();
    html.push_str(&heading("Attestation evidence"));
    html.push_str(&table(
        &[
            "Asset",
            "Type",
            "Verified",
            "Measurement",
            "Loaded upatches",
        ],
        &evidence_rows,
    ));
    html
}

fn render_jobs(data: &HashMap<String, Value>) -> String {
    let jobs = items(data_value(data, "jobs"), &["jobs"], "id");
    let rows = jobs
        .iter()
        .map(|job| {
            vec![
                cell(job, &["id"]),
                cell(job, &["action"]),
                cell(job, &["agent_id", "asset_id"]),
                cell(job, &["status"]),
                cell(job, &["requested_by"]),
                cell(job, &["submitted_at"]),
            ]
        })
        .collect::<Vec<_>>();
    format!(
        "{}{}",
        heading("Recent jobs"),
        table(
            &["Job", "Action", "Asset", "Status", "Actor", "Submitted"],
            &rows
        )
    )
}

fn render_audit(data: &HashMap<String, Value>) -> String {
    let events = items(data_value(data, "audit"), &["events"], "event");
    let rows = events
        .iter()
        .map(|event| {
            vec![
                cell(event, &["timestamp"]),
                cell(event, &["event"]),
                cell(event, &["requested_by"]),
                cell(event, &["details"]),
            ]
        })
        .collect::<Vec<_>>();
    format!(
        "{}{}",
        heading("Audit trail"),
        table(&["Time", "Event", "Actor", "Details"], &rows)
    )
}

fn render_content() {
    let (section, data) = APP.with(|app| {
        let app = app.borrow();
        (app.section, app.data.clone())
    });
    let html = match section {
        Section::Overview => render_overview(&data),
        Section::Approvals => render_approvals(&data),
        Section::Agents => render_agents(&data),
        Section::Vulnerabilities => render_vulnerabilities(&data),
        Section::Shirudo => render_shirudo(&data),
        Section::Jobs => render_jobs(&data),
        Section::Audit => render_audit(&data),
    };
    if let Some(panel) =
        document().and_then(|doc| doc.get_element_by_id(&format!("section-{}", section.key())))
    {
        panel.set_inner_html(&html);
    }
}

fn encode_segment(value: &str) -> String {
    encode_uri_component(value).as_string().unwrap_or_default()
}

async fn api(path: &str, method: &str, body: Option<&str>) -> Result<Value, String> {
    let window = web_sys::window().ok_or_else(|| "window unavailable".to_string())?;
    let base = window
        .location()
        .href()
        .map_err(|_| "location unavailable".to_string())?;
    let url = Url::new_with_base(path, &base).map_err(|_| "invalid url".to_string())?;
    let headers = Headers::new().map_err(|_| "headers unavailable".to_string())?;
    headers
        .set("X-API-Key", &api_key().unwrap_or_default())
        .map_err(|_| "api key header failed".to_string())?;
    if body.is_some() {
        headers
            .set("Content-Type", "application/json")
            .map_err(|_| "content type header failed".to_string())?;
    }
    let init = RequestInit::new();
    init.set_method(method);
    init.set_headers(&headers);
    if let Some(payload) = body {
        init.set_body(&JsValue::from_str(payload));
    }
    let request = Request::new_with_str_and_init(&url.href(), &init)
        .map_err(|_| "request failed".to_string())?;
    let response = JsFuture::from(window.fetch_with_request(&request))
        .await
        .map_err(|_| "fetch failed".to_string())?;
    let response: Response = response
        .dyn_into()
        .map_err(|_| "invalid response".to_string())?;
    if !response.ok() {
        return Err(format!("HTTP {}", response.status()));
    }
    let text = JsFuture::from(response.text().map_err(|_| "read failed".to_string())?)
        .await
        .map_err(|_| "read failed".to_string())?
        .as_string()
        .ok_or_else(|| "invalid response text".to_string())?;
    serde_json::from_str(&text).map_err(|error| error.to_string())
}

fn insert_data(key: String, value: Value) {
    APP.with(|app| {
        app.borrow_mut().data.insert(key, value);
    });
}

async fn refresh() {
    if api_key().is_none() {
        set_status("Disconnected");
        render_content();
        return;
    }
    if BUSY.with(|busy| busy.replace(true)) {
        return;
    }
    set_status("Connecting…");
    let routes: &[(&str, &str)] = &[
        ("health", "/health"),
        ("agents", "/agents"),
        ("approvals", "/agent/jobs/pending-approvals"),
        ("jobs", "/jobs"),
        ("audit", "/audit/log"),
        ("assets", "/assets"),
        ("vulnerabilities", "/vulnerabilities"),
        ("patches", "/patches"),
        ("upatches", "/shirudo/upatches"),
        ("shirudo_status", "/shirudo/status"),
    ];
    let mut failures = 0usize;
    for (key, path) in routes {
        match api(path, "GET", None).await {
            Ok(value) => insert_data((*key).to_string(), value),
            Err(_) => failures += 1,
        }
    }
    let assets = APP.with(|app| {
        let app = app.borrow();
        items(app.data.get("assets"), &["assets"], "agent_id")
    });
    for asset in assets.iter().take(3) {
        let id = raw(asset, &["agent_id", "id"]);
        if id.is_empty() {
            continue;
        }
        let segment = encode_segment(&id);
        if let Ok(value) = api(&format!("/assets/{}/vulnerabilities", segment), "GET", None).await {
            insert_data(format!("asset-vulns:{}", id), value);
        }
        if let Ok(value) = api(&format!("/shirudo/attestation/{}", segment), "GET", None).await {
            insert_data(format!("attestation:{}", id), value);
        }
    }
    set_status(if failures == 0 {
        "Connected"
    } else {
        "Connection issue"
    });
    render_content();
    BUSY.with(|busy| *busy.borrow_mut() = false);
}

async fn approve(job_id: String) {
    let path = format!("/agent/jobs/{}/approve", encode_segment(&job_id));
    let message = match api(&path, "POST", Some(r#"{"approver":"web-console"}"#)).await {
        Ok(_) => "Approval submitted".to_string(),
        Err(error) => format!("Approval failed: {}", error),
    };
    refresh().await;
    set_status(&message);
}

async fn call_mcp(tool: String, item_id: String, asset_id: String, job_id: String) {
    let mut arguments = Map::new();
    arguments.insert("asset_id".to_string(), Value::String(asset_id));
    match tool.as_str() {
        "apply_patch" => {
            arguments.insert("patch_id".to_string(), Value::String(item_id));
        }
        "rollback_patch" => {
            arguments.insert("patch_id".to_string(), Value::String(item_id));
            if !job_id.is_empty() {
                arguments.insert("job_id".to_string(), Value::String(job_id));
            }
        }
        "deploy_upatch" => {
            arguments.insert("upatch_id".to_string(), Value::String(item_id));
        }
        _ => {}
    }
    let body = json!({
        "tool": tool,
        "arguments": Value::Object(arguments),
        "actor": {"type": "human", "id": "web-console"},
        "source": "console"
    })
    .to_string();
    let message = match api("/mcp/call", "POST", Some(&body)).await {
        Ok(value) => match value.get("status").and_then(Value::as_str) {
            Some(status) => format!("Queued: {}", status),
            None => "Request submitted".to_string(),
        },
        Err(error) => format!("Request failed: {}", error),
    };
    refresh().await;
    set_status(&message);
}
