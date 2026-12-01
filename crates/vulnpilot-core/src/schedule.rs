//! launchd scheduling (no daemon). `schedule install` writes a LaunchAgent that runs
//! `vulnpilot-cli scan --all` on an interval; the GUI does not need to be open. Phase 3 adds the second
//! agent (KEV tracker). The agent is only WRITTEN here: loading it is the user's `launchctl` command.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

pub const SCAN_LABEL: &str = "com.vulnpilot.scan";
pub const MIN_INTERVAL_HOURS: u64 = 1;

#[derive(Debug, Clone)]
pub struct AgentSpec {
    pub label: String,
    pub program_args: Vec<String>,
    pub interval_secs: u64,
    pub stdout: PathBuf,
    pub stderr: PathBuf,
    /// Baked into the agent so it uses the same config dir as the shell that installed it.
    pub vulnpilot_home: Option<String>,
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

pub fn render_plist(spec: &AgentSpec) -> String {
    let args: String = spec.program_args.iter().map(|a| format!("        <string>{}</string>\n", xml(a))).collect();
    let mut env = String::from("        <key>RUST_LOG</key>\n        <string>warn</string>\n");
    if let Some(h) = &spec.vulnpilot_home {
        env.push_str(&format!("        <key>VULNPILOT_HOME</key>\n        <string>{}</string>\n", xml(h)));
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
{args}    </array>
    <key>StartInterval</key>
    <integer>{interval}</integer>
    <key>RunAtLoad</key>
    <false/>
    <key>StandardOutPath</key>
    <string>{out}</string>
    <key>StandardErrorPath</key>
    <string>{err}</string>
    <key>ProcessType</key>
    <string>Background</string>
    <key>Nice</key>
    <integer>10</integer>
    <key>LowPriorityIO</key>
    <true/>
    <key>EnvironmentVariables</key>
    <dict>
{env}    </dict>
</dict>
</plist>
"#,
        label = xml(&spec.label),
        args = args,
        interval = spec.interval_secs,
        out = xml(&spec.stdout.to_string_lossy()),
        err = xml(&spec.stderr.to_string_lossy()),
        env = env,
    )
}

/// The host-scan agent: `<exe> --scope <scope> scan --all --report html,json --out <reports>`.
pub fn scan_agent(exe: &Path, scope: &Path, interval_hours: u64, reports_dir: &Path, log_dir: &Path, home: Option<String>) -> Result<AgentSpec> {
    if interval_hours < MIN_INTERVAL_HOURS {
        bail!("scan interval must be at least {MIN_INTERVAL_HOURS} hour (this tool is meant to be polite)");
    }
    for (what, p) in [("executable", exe), ("scope file", scope), ("reports directory", reports_dir), ("log directory", log_dir)] {
        if !p.is_absolute() {
            bail!("launchd needs an absolute path for the {what}: {}", p.display());
        }
    }
    Ok(AgentSpec {
        label: SCAN_LABEL.to_string(),
        program_args: vec![
            exe.to_string_lossy().into_owned(),
            "--scope".into(),
            scope.to_string_lossy().into_owned(),
            "scan".into(),
            "--all".into(),
            "--report".into(),
            "html,json".into(),
            "--out".into(),
            reports_dir.to_string_lossy().into_owned(),
        ],
        interval_secs: interval_hours * 3600,
        stdout: log_dir.join("scan.out.log"),
        stderr: log_dir.join("scan.err.log"),
        vulnpilot_home: home,
    })
}

pub fn launch_agents_dir() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(".")).join("Library").join("LaunchAgents")
}

pub fn plist_path(dir: &Path, label: &str) -> PathBuf {
    dir.join(format!("{label}.plist"))
}

/// Write the agent plist (and make sure its log directory exists). Does not load it.
pub fn install(dir: &Path, spec: &AgentSpec) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    if let Some(logs) = spec.stdout.parent() {
        std::fs::create_dir_all(logs)?;
    }
    let path = plist_path(dir, &spec.label);
    std::fs::write(&path, render_plist(spec))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
    }
    Ok(path)
}

/// Remove the plist. `Ok(None)` if it was not installed.
pub fn uninstall(dir: &Path, label: &str) -> Result<Option<PathBuf>> {
    let path = plist_path(dir, label);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(Some(path)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("cannot remove {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> AgentSpec {
        scan_agent(Path::new("/opt/vp/vulnpilot-cli"), Path::new("/Users/me/scope.yaml"), 24, Path::new("/Users/me/.config/vulnpilot/reports"), Path::new("/Users/me/Library/Logs/vulnpilot"), None).unwrap()
    }

    #[test]
    fn plist_has_the_expected_structure() {
        let p = render_plist(&spec());
        for needle in [
            "<key>Label</key>\n    <string>com.vulnpilot.scan</string>",
            "<string>/opt/vp/vulnpilot-cli</string>",
            "<string>--scope</string>",
            "<string>scan</string>",
            "<string>--all</string>",
            "<key>StartInterval</key>\n    <integer>86400</integer>",
            "<key>RunAtLoad</key>\n    <false/>",
            "/Users/me/Library/Logs/vulnpilot/scan.out.log",
            "/Users/me/Library/Logs/vulnpilot/scan.err.log",
            "<key>Nice</key>",
        ] {
            assert!(p.contains(needle), "missing {needle:?} in\n{p}");
        }
        assert!(p.starts_with("<?xml") && p.trim_end().ends_with("</plist>"));
        assert!(!p.contains("VULNPILOT_HOME"));
    }

    #[test]
    fn paths_are_xml_escaped() {
        let s = scan_agent(Path::new("/a&b/<cli>"), Path::new("/s \"q\".yaml"), 2, Path::new("/r"), Path::new("/l"), Some("/h'om&e".into())).unwrap();
        let p = render_plist(&s);
        assert!(p.contains("/a&amp;b/&lt;cli&gt;") && p.contains("&quot;q&quot;") && p.contains("/h&apos;om&amp;e"), "{p}");
        assert!(!p.contains("<cli>"));
        assert!(p.contains("<key>VULNPILOT_HOME</key>"));
    }

    #[test]
    fn interval_and_paths_are_validated() {
        assert!(scan_agent(Path::new("/x"), Path::new("/s"), 0, Path::new("/r"), Path::new("/l"), None).is_err());
        assert!(scan_agent(Path::new("relative/cli"), Path::new("/s"), 1, Path::new("/r"), Path::new("/l"), None).is_err());
        assert!(scan_agent(Path::new("/x"), Path::new("scope.yaml"), 1, Path::new("/r"), Path::new("/l"), None).is_err());
    }

    #[test]
    fn install_and_uninstall_round_trip() {
        let dir = std::env::temp_dir().join(format!("vp-la-{}-{}", std::process::id(), rand::random::<u32>()));
        let mut s = spec();
        s.stdout = dir.join("logs/scan.out.log");
        s.stderr = dir.join("logs/scan.err.log");
        let path = install(&dir.join("LaunchAgents"), &s).unwrap();
        assert!(path.ends_with("com.vulnpilot.scan.plist"));
        assert!(std::fs::read_to_string(&path).unwrap().contains("com.vulnpilot.scan"));
        assert!(dir.join("logs").is_dir(), "log dir is created so launchd can open the log files");
        assert_eq!(uninstall(&dir.join("LaunchAgents"), SCAN_LABEL).unwrap(), Some(path.clone()));
        assert!(!path.exists());
        assert_eq!(uninstall(&dir.join("LaunchAgents"), SCAN_LABEL).unwrap(), None);
    }
}
