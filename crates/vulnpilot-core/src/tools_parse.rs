// Parsers for each external tool's output. Pure functions (no I/O), so they are unit-tested against captured
// sample output and run the same whether or not the tool is installed. Each returns (findings, facts):
// findings are security issues ready to merge into the store; facts are recon lines (subdomains, ports, tech).
//
// Everything parsed here is UNTRUSTED (a tool's view of a remote server), so strings go through `Evidence`,
// which redacts and truncates, and are capped in count.

use serde_json::Value;

const MAX_FACTS: usize = 400;
const MAX_FINDINGS: usize = 300;

#[allow(clippy::too_many_arguments)]
fn finding(e: &HostEntry, check: &str, title: impl Into<String>, sev: Severity, tier: Intensity, endpoint: impl Into<String>, note: impl Into<String>, snippet: Option<&str>, fix: &str) -> Finding {
    Finding::new(check, title, sev, tier.tier(), e.hostname(), endpoint, Evidence::new(format!("{} via {check}", e.hostname()), note, snippet), fix)
}

fn jsonl(stdout: &str) -> impl Iterator<Item = Value> + '_ {
    stdout.lines().map(str::trim).filter(|l| l.starts_with('{')).filter_map(|l| serde_json::from_str::<Value>(l).ok())
}

fn arr_strs(v: &Value, key: &str) -> Vec<String> {
    v.get(key).and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

fn parse(tool: &ExtTool, e: &HostEntry, stdout: &str) -> (Vec<Finding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut facts = Vec::new();
    match tool.id {
        "subfinder" => {
            for v in jsonl(stdout) {
                if let Some(h) = v.get("host").and_then(Value::as_str) {
                    facts.push(format!("subdomain {h}"));
                }
            }
        }
        "dnsx" => {
            for v in jsonl(stdout) {
                let host = v.get("host").and_then(Value::as_str).unwrap_or(e.hostname());
                for (k, label) in [("a", "A"), ("aaaa", "AAAA"), ("cname", "CNAME"), ("ns", "NS"), ("mx", "MX")] {
                    for rec in arr_strs(&v, k) {
                        facts.push(format!("{host} {label} {rec}"));
                    }
                }
            }
        }
        "httpx" => {
            for v in jsonl(stdout) {
                let url = v.get("url").and_then(Value::as_str).unwrap_or("");
                let status = v.get("status_code").and_then(Value::as_i64).unwrap_or(0);
                let title = v.get("title").and_then(Value::as_str).unwrap_or("");
                let server = v.get("webserver").and_then(Value::as_str).unwrap_or("");
                let tech = arr_strs(&v, "tech").join(", ");
                facts.push(format!("{status} {url} {title}{}{}", if server.is_empty() { String::new() } else { format!(" · {server}") }, if tech.is_empty() { String::new() } else { format!(" · {tech}") }));
            }
        }
        "tlsx" => {
            for v in jsonl(stdout) {
                let ver = v.get("tls_version").and_then(Value::as_str).unwrap_or("");
                let issuer = v.get("issuer_dn").and_then(Value::as_str).or_else(|| v.get("issuer_org").and_then(Value::as_str)).unwrap_or("");
                let not_after = v.get("not_after").and_then(Value::as_str).unwrap_or("");
                let expired = v.get("expired").and_then(Value::as_bool).unwrap_or(false);
                facts.push(format!("TLS {ver} · expires {not_after} · issuer {issuer}"));
                if expired {
                    findings.push(finding(e, "tls-expiry", "TLS certificate expired", Severity::High, Intensity::Passive, "/", format!("certificate expired ({not_after})"), None, "Renew and deploy a valid certificate."));
                }
            }
        }
        "whatweb" => {
            if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(stdout) {
                for it in items {
                    if let Some(plugins) = it.get("plugins").and_then(Value::as_object) {
                        let names: Vec<&str> = plugins.keys().map(String::as_str).take(40).collect();
                        if !names.is_empty() {
                            facts.push(format!("tech {}", names.join(", ")));
                        }
                    }
                }
            }
        }
        "wafw00f" => {
            if let Ok(val) = serde_json::from_str::<Value>(stdout) {
                let items = val.as_array().cloned().unwrap_or_else(|| vec![val]);
                for it in items {
                    let detected = it.get("detected").and_then(Value::as_bool).unwrap_or(false);
                    let fw = it.get("firewall").and_then(Value::as_str).unwrap_or("");
                    if detected && !fw.is_empty() && fw != "None" {
                        facts.push(format!("WAF/CDN: {fw}"));
                    } else {
                        facts.push("no WAF detected".to_string());
                    }
                }
            }
        }
        "katana" => {
            for v in jsonl(stdout) {
                let ep = v.get("request").and_then(|r| r.get("endpoint")).and_then(Value::as_str).or_else(|| v.get("endpoint").and_then(Value::as_str));
                if let Some(u) = ep {
                    facts.push(format!("url {u}"));
                }
            }
        }
        "nmap" => {
            for (port, proto, svc, version, sensitive) in nmap_ports(stdout) {
                let where_ = format!("{proto}/{port}");
                if sensitive {
                    findings.push(finding(e, "nmap", format!("Sensitive service exposed on port {port}"), Severity::Medium, Intensity::Active, where_.clone(), format!("{svc} {version} open on {port}/{proto}"), None, "Confirm this service should be reachable from the internet; restrict it to a VPN or allowlist if not."));
                }
                facts.push(format!("open {proto}/{port} {svc} {version}").trim().to_string());
            }
        }
        "naabu" => {
            for v in jsonl(stdout) {
                if let Some(port) = v.get("port").and_then(Value::as_i64) {
                    let sensitive = SENSITIVE_PORTS.contains(&(port as u16));
                    if sensitive {
                        findings.push(finding(e, "naabu", format!("Sensitive port {port} open"), Severity::Medium, Intensity::Active, format!("tcp/{port}"), format!("tcp port {port} open"), None, "Confirm this port should be internet-reachable; restrict it if not."));
                    }
                    facts.push(format!("open tcp/{port}"));
                }
            }
        }
        "ffuf" => {
            if let Ok(val) = serde_json::from_str::<Value>(stdout) {
                for r in val.get("results").and_then(Value::as_array).cloned().unwrap_or_default() {
                    let path = r.get("input").and_then(|i| i.get("FUZZ")).and_then(Value::as_str).unwrap_or("");
                    let status = r.get("status").and_then(Value::as_i64).unwrap_or(0);
                    findings.push(discovered(e, "ffuf", path, status));
                }
            }
        }
        "feroxbuster" => {
            for v in jsonl(stdout) {
                if v.get("type").and_then(Value::as_str) != Some("response") {
                    continue;
                }
                let url = v.get("url").and_then(Value::as_str).unwrap_or("");
                let status = v.get("status").and_then(Value::as_i64).unwrap_or(0);
                let path = url.rsplit('/').next().unwrap_or(url);
                findings.push(discovered(e, "feroxbuster", path, status));
            }
        }
        "dalfox" => {
            if let Ok(Value::Array(pocs)) = serde_json::from_str::<Value>(stdout) {
                for p in pocs {
                    let param = p.get("param").and_then(Value::as_str).unwrap_or("");
                    let poc = p.get("data").and_then(Value::as_str).or_else(|| p.get("poc").and_then(Value::as_str)).unwrap_or("");
                    let cwe = p.get("cwe").and_then(Value::as_str).unwrap_or("CWE-79");
                    let mut f = finding(e, "dalfox", "Reflected XSS", Severity::High, Intensity::Active, format!("?{param}"), format!("reflected XSS in parameter '{param}' ({cwe})"), Some(poc), "Context-encode output and apply a strict Content-Security-Policy.");
                    f.cve = None;
                    findings.push(f);
                }
            }
        }
        "nikto" => {
            for line in stdout.lines().map(str::trim) {
                let Some(rest) = line.strip_prefix("+ ") else { continue };
                if rest.is_empty() || rest.starts_with("Target") || rest.starts_with("Start Time") || rest.starts_with("End Time") || rest.starts_with("Server:") || rest.contains("host(s) tested") {
                    continue;
                }
                let sev = if rest.to_ascii_lowercase().contains("osvdb") || rest.to_ascii_lowercase().contains("vulnerab") { Severity::Medium } else { Severity::Low };
                findings.push(finding(e, "nikto", nikto_title(rest), sev, Intensity::Active, "/", rest, None, "Review the server configuration and apply the referenced fix."));
                if findings.len() >= MAX_FINDINGS {
                    break;
                }
            }
        }
        "sqlmap" => {
            let low = stdout.to_ascii_lowercase();
            // Check the negative verdict first: "all tested parameters do not appear to be injectable" contains
            // both "parameter" and "injectable", so a naive positive match would misfire on a clean result.
            if low.contains("do not appear to be injectable") || low.contains("all tested parameters do not") {
                facts.push("sqlmap: no injectable parameter found".to_string());
            } else if low.contains("is vulnerable") || low.contains("is injectable") || low.contains("appears to be injectable") {
                let dbms = stdout.lines().find(|l| l.to_ascii_lowercase().contains("back-end dbms")).map(str::trim).unwrap_or("");
                findings.push(finding(e, "sqlmap", "SQL injection", Severity::Critical, Intensity::Active, "/", format!("sqlmap reports an injectable parameter. {dbms}"), None, "Use parameterised queries / prepared statements; never build SQL from user input. Fix urgently."));
            }
        }
        _ => {}
    }
    facts.truncate(MAX_FACTS);
    findings.truncate(MAX_FINDINGS);
    (findings, facts)
}

const SENSITIVE_PORTS: &[u16] = &[21, 23, 25, 135, 139, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 5984, 6379, 9200, 11211, 27017];

fn discovered(e: &HostEntry, check: &str, path: &str, status: i64) -> Finding {
    let ep = format!("/{}", path.trim_start_matches('/'));
    let sev = match status {
        401 | 403 => Severity::Low,
        500 => Severity::Low,
        _ => Severity::Info,
    };
    finding(e, check, format!("Path found: {ep} ({status})"), sev, Intensity::Active, ep.clone(), format!("content discovery found {ep} returning {status}"), None, "Confirm this path is meant to be public; remove or protect it if not.")
}

fn nikto_title(rest: &str) -> String {
    rest.split(':').next().unwrap_or(rest).chars().take(80).collect()
}

/// Parse nmap grepable (`-oG -`) output: returns (port, proto, service, version, is_sensitive).
fn nmap_ports(stdout: &str) -> Vec<(u16, String, String, String, bool)> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let Some(idx) = line.find("Ports:") else { continue };
        let ports = &line[idx + 6..];
        for spec in ports.split(',') {
            // format: port/state/proto//service//version/
            let parts: Vec<&str> = spec.trim().split('/').collect();
            if parts.len() < 3 || parts[1] != "open" {
                continue;
            }
            let Ok(port) = parts[0].parse::<u16>() else { continue };
            let proto = parts[2].to_string();
            let svc = parts.get(4).unwrap_or(&"").to_string();
            let version = parts.get(6).unwrap_or(&"").replace('|', " ").trim().to_string();
            let sensitive = SENSITIVE_PORTS.contains(&port);
            out.push((port, proto, svc, version, sensitive));
        }
    }
    out
}
