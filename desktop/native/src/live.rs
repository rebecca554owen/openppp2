use super::*;
use openppp2_client_core::preferences::{load_preferences, save_preferences, Preferences};
use serde_json::json;

pub struct Sandbox(pub PathBuf);

pub fn record_flow_check(window: &AppWindow, path: &std::path::Path, second: u64) {
    use slint::Model;
    use std::io::Write;
    let Ok(mut out) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    else {
        return;
    };
    for row in window.get_flow_rows().iter() {
        if row.destination.as_str() != "www.cloudflare.com:443" {
            continue;
        }
        let owner = row.process.eq_ignore_ascii_case("powershell.exe");
        let routed = matches!(row.route.as_str(), "proxy" | "direct");
        let counters = row.total.as_str() != "—" && row.total.as_str() != "0 B";
        let rates = row.down.as_str() != "—" && row.up.as_str() != "—";
        let _ = writeln!(
            out,
            "{second},{owner},{routed},{counters},{rates},{},{}",
            row.heat > 0,
            row.closed
        );
    }
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
pub fn prepare() -> Result<Sandbox, Box<dyn std::error::Error>> {
    let root =
        PathBuf::from(std::env::var_os("APPDATA").ok_or("APPDATA")?).join("org.openppp2.client");
    let prefs =
        load_preferences(&root.join("preferences.json")).map_err(|_| "Cannot load preferences")?;
    let name = std::env::var("OPENPPP2_TEST_NODE")?;
    let mut node = prefs
        .manual_nodes
        .into_iter()
        .find(|n| n.name == name)
        .ok_or("Missing test node")?;
    let config = node.config.as_mut().ok_or("Missing config")?;
    for (key, port) in [("http-proxy", 38421), ("socks-proxy", 38422)] {
        let _listener = std::net::TcpListener::bind(("127.0.0.1", port))?;
        config["client"][key] = json!({"bind":"127.0.0.1","port":port});
    }
    let mut isolated = Preferences::default();
    isolated.raw_config = prefs.raw_config;
    isolated.manual_nodes.push(node);
    isolated.settings.connection_mode = "proxy".into();
    isolated.settings.auto_system_proxy = false;
    isolated.ppp_path = std::env::var("OPENPPP2_TEST_KERNEL")?;
    let path = std::env::temp_dir().join(format!("openppp2-live-{}", std::process::id()));
    std::fs::create_dir(&path)?;
    let sandbox = Sandbox(path);
    save_preferences(&sandbox.0.join("preferences.json"), &isolated)?;
    Ok(sandbox)
}
