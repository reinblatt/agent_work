pub fn boot_js() -> &'static str {
    r#"import init from "/console/safe_endpoint_console.js";
init("/console/safe_endpoint_console_bg.wasm");
"#
}

pub fn index_html() -> &'static str {
    r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Safe Endpoint Agent - Operations</title>
<style>
:root{color-scheme:dark;--bg:#0b1020;--panel:#121a2e;--panel2:#18223a;--text:#e8edf7;--muted:#9aa7c2;--accent:#6ea8fe;--border:#26324d;--bad:#ff8f8f;--warn:#ffca6a;--good:#6fe0a1}
:root[data-theme="light"]{color-scheme:light;--bg:#f4f7fc;--panel:#fff;--panel2:#f0f4fb;--text:#15213a;--muted:#5c6a86;--accent:#2563eb;--border:#dbe3f0;--bad:#b42318;--warn:#8a5a00;--good:#16794b}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
button,input{font:inherit}
button{cursor:pointer}
#app{min-height:100vh}
.shell{display:flex;min-height:100vh}
.sidebar{width:224px;flex:0 0 224px;background:var(--panel);border-right:1px solid var(--border);padding:20px 14px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:16px;padding:6px 8px 18px}
.brand-dot{width:10px;height:10px;border-radius:50%;background:var(--accent)}
.nav-label{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.12em;padding:8px}
.nav-btn,.chip,.btn{border:1px solid var(--border);background:var(--panel2);color:var(--text);border-radius:8px;padding:8px 12px}
.nav-btn{display:block;width:100%;text-align:left;margin-bottom:5px}
.nav-btn.active,.nav-btn:hover,.chip:hover{border-color:var(--accent);color:var(--accent)}
.main{flex:1;min-width:0}
.topbar{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;padding:14px 24px;background:var(--panel);border-bottom:1px solid var(--border)}
.topbar-title{font-size:18px;font-weight:700}
.tools{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.label,.muted{color:var(--muted)}
.status{border:1px solid var(--border);border-radius:999px;padding:4px 10px;font-size:12px}
.content{padding:24px}
.section{display:none}.section.active{display:block}
.hero{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:26px;margin-bottom:20px}
.hero h1{margin:0 0 8px;font-size:26px}.hero p{margin:0;color:var(--muted)}
h2{font-size:18px;margin:26px 0 12px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:16px}
.card-label{color:var(--muted);font-size:12px}.card-value{font-size:21px;font-weight:700;margin-top:5px;word-break:break-word}
.table-wrap{overflow:auto;border:1px solid var(--border);border-radius:12px;background:var(--panel)}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--border);vertical-align:top}
th{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.06em}
tr:last-child td{border-bottom:0}
.btn.primary{background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600}
.btn.small{padding:4px 9px;font-size:12px}
.good{color:var(--good)}.warn{color:var(--warn)}.bad{color:var(--bad)}
.field{display:flex;align-items:center;gap:8px;margin:10px 0 14px}
.field input{background:var(--panel2);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:8px 10px;min-width:260px}
.gate{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;background:rgba(4,8,18,.76);z-index:10;padding:20px}
.gate.hidden{display:none}
.gate-card{width:min(420px,100%);background:var(--panel);border:1px solid var(--border);border-radius:16px;padding:26px}
.gate-card h1{margin:0 0 8px;font-size:22px}.gate-card p{color:var(--muted);margin:0 0 18px}
.gate-card input{width:100%;background:var(--panel2);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:10px 12px}
.gate-actions{display:flex;justify-content:flex-end;gap:10px;margin-top:18px}
@media(max-width:900px){.sidebar{width:auto;flex:auto;border-right:0;border-bottom:1px solid var(--border)}.shell{display:block}.content{padding:16px}}
</style>
</head>
<body>
<div id="app"></div>
<div id="boot-strings" hidden>
Endpoint operations, without the raw shell.
Waiting on your approval
Enrolled agents
Vulnerabilities
Patch catalog
Shirudo
Recent jobs
Audit trail
Signed upatch catalog
Target enforcement
Attestation evidence
Connect to the control plane
</div>
<script type="module" src="/console/boot.js"></script>
</body>
</html>
"#
}
