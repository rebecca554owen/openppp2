use openppp2_client_core::service::ClientService;
use rfd::FileDialog;
use serde_json::{json, Value};

#[derive(Default)]
pub struct Request {
    pub action: String,
    pub node: String,
    pub source: String,
    pub draft: String,
    pub target: String,
    pub network: String,
    pub port: Option<u16>,
    pub page: i32,
    pub editor: String,
}
pub enum Response {
    Recovered,
    Done,
    Edit(String, String),
    Report(String),
    Exit,
}
use Response::*;

fn pretty(value: Value) -> String {
    serde_json::to_string_pretty(&value).unwrap()
}
fn parse(raw: &str) -> Result<Value, String> {
    serde_json::from_str(raw).map_err(|e| e.to_string())
}
fn confirm(message: &str) -> bool {
    rfd::MessageDialog::new()
        .set_title("OpenPPP2")
        .set_description(message)
        .set_buttons(rfd::MessageButtons::YesNo)
        .show()
        == rfd::MessageDialogResult::Yes
}
pub fn execute(s: &ClientService, r: Request) -> Result<Response, String> {
    let b = s.bootstrap()?;
    let a = r.action.as_str();
    let edit = |kind: &str, v: Value| Ok(Edit(kind.into(), pretty(v)));
    let report = |v: Value| Ok(Report(pretty(v)));
    if let Some(action) = a.strip_prefix("pref:") {
        let (key, value) = preference_change(&b.settings, action)?;
        s.update_setting(key.into(), value)?;
        return Ok(Done);
    }
    match a {
        "toggle" => {
            if b.connection.recovery_pending {
                return recover(s);
            } else if b.connection.pid.is_some() {
                s.disconnect()?;
            } else if !r.node.is_empty() {
                s.connect(r.node)?;
            } else {
                return Err("请选择节点".into());
            }
        }
        "ping" => {
            s.probe_latency(None)?;
        }
        "star" => s.toggle_favorite(r.node)?,
        "delete" => {
            if confirm("删除所选节点或订阅？") {
                if !r.source.is_empty() {
                    s.delete_subscription(r.source)?;
                } else if !r.node.is_empty() {
                    s.delete_manual_node(r.node)?;
                }
            }
        }
        "sync" => {
            let source = b
                .subscription
                .and_then(|v| v.sources.into_iter().find(|v| v.id == r.source))
                .ok_or("请选择订阅来源")?;
            s.refresh_subscription(source.url, Some(source.id))?;
        }
        "new" => return edit("node", new_node()?),
        "source" => {
            return edit(
                "source",
                json!({"id":"","name":"","url":"","enabled":true,"lastSyncedAt":0}),
            )
        }
        "import" => {
            if let Some(path) = FileDialog::new().add_filter("JSON", &["json"]).pick_file() {
                let raw = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
                let mut v = parse(&raw)?;
                if let Some(obj) = v.as_object_mut() {
                    obj.remove("id");
                }
                return edit("node", v);
            }
        }
        "export" => {
            if r.page != 4 && !confirm("配置可能含有私密信息，确认导出到本地文件？")
            {
                return Ok(Done);
            }
            if let Some(path) = FileDialog::new()
                .set_file_name(if r.page == 4 {
                    "session.log"
                } else {
                    "node.json"
                })
                .save_file()
            {
                std::fs::write(path, r.draft).map_err(|e| e.to_string())?;
            }
        }
        "psk" => {
            #[cfg(windows)]
            return Err("Windows transport-auth PSK files are not supported by this candidate; existing authentication settings were not changed.".into());
            #[cfg(not(windows))]
            if r.editor == "node" {
                if let Some(path) = FileDialog::new().add_filter("PSK", &["hex"]).pick_file() {
                    let mut v = parse(&r.draft)?;
                    let cfg = v
                        .get_mut("config")
                        .and_then(Value::as_object_mut)
                        .ok_or("config")?;
                    let client = cfg
                        .get_mut("client")
                        .and_then(Value::as_object_mut)
                        .ok_or("client")?;
                    client.insert("transport-auth".into(), json!({"enabled":true}));
                    let auth = cfg
                        .entry("transport-auth")
                        .or_insert_with(|| json!({"keys":[{"state":"active","id":"default"}]}));
                    let entry = auth
                        .get_mut("keys")
                        .and_then(Value::as_array_mut)
                        .and_then(|keys| keys.iter_mut().find(|k| k["state"] == "active"))
                        .and_then(Value::as_object_mut)
                        .ok_or("缺少 active key")?;
                    entry.insert("secret-file".into(), json!(path));
                    return edit("node", v);
                }
            }
        }
        "save" => {
            let v = parse(&r.draft)?;
            match r.editor.as_str() {
                "source" => {
                    let saved = s.save_subscription(
                        serde_json::from_value(v.clone()).map_err(|e| e.to_string())?,
                    )?;
                    let source = saved
                        .sources
                        .iter()
                        .find(|src| {
                            v["id"] == src.id
                                || (v["id"] == ""
                                    && !b
                                        .subscription
                                        .iter()
                                        .flat_map(|sub| &sub.sources)
                                        .any(|old| old.id == src.id))
                        })
                        .ok_or("Saved subscription unavailable")?;
                    return edit("source", json!(source));
                }
                "node" => {
                    let saved = s.upsert_manual_node(
                        serde_json::from_value(v.clone()).map_err(|e| e.to_string())?,
                    )?;
                    let mut draft = v;
                    if draft["id"].as_str().unwrap_or_default().is_empty() {
                        let node = saved
                            .nodes
                            .iter()
                            .find(|n| {
                                !b.subscription
                                    .iter()
                                    .flat_map(|sub| &sub.nodes)
                                    .any(|old| old.id == n.id)
                            })
                            .ok_or("Saved node unavailable")?;
                        draft["id"] = json!(node.id);
                    }
                    return edit("node", draft);
                }
                "config" => s.update_config(r.draft)?,
                "launch" => {
                    s.update_launch_options(v)?;
                }
                "network" => {
                    s.update_network(v)?;
                }
                key if key.starts_with("setting:") => s.update_setting(key[8..].into(), v)?,
                _ => return Err("请选择可编辑项目".into()),
            }
        }
        "mode" => s.update_setting(
            "connectionMode".into(),
            if b.settings["connectionMode"] == "proxy" {
                json!("client")
            } else {
                json!("proxy")
            },
        )?,
        "pick" => {
            if let Some(path) = ClientService::pick_executable()? {
                s.update_setting("pppPath".into(), json!(path))?;
            }
        }
        "folder" => s.open_data()?,
        "version" => return report(s.kernel_info()?),
        "preview" => return report(s.preview((!r.node.is_empty()).then_some(r.node))?),
        "config" => return Ok(Edit(a.into(), b.config)),
        "network" => return edit(a, b.network_overrides),
        "launch" => return edit(a, json!(b.launch_options)),
        "recover" => return recover(s),
        "restore" if b.connection.pid.is_none() && b.connection.recovery_pending => {
            return recover(s)
        }
        "restore" => s.restore_proxy(false)?,
        "elevate" => {
            s.elevate()?;
            return Ok(Exit);
        }
        "load" => {
            let p = s.policy_load()?;
            return edit("policy", json!({"policy":p.policy,"rules":p.rules}));
        }
        "enable" => {
            s.policy_set_enabled(!b.policy_enabled)?;
        }
        "report" => return report(json!(s.policy_status()?)),
        "update" => return report(json!(s.policy_update()?)),
        "reset" => {
            if confirm("重置 Fake IP？") {
                return Ok(Report(s.policy_reset_fake_ip()?));
            }
        }
        "migrate" | "proxy-all" | "direct-all" | "split-cn" => {
            let p = if a == "migrate" {
                s.policy_migrate()?
            } else {
                s.policy_init(a.into(), None, None)?
            };
            return edit("policy", json!({"policy":p.policy,"rules":p.rules}));
        }
        "policy" | "explain" | "check" => {
            let v = parse(&r.draft)?;
            let policy = v["policy"].clone();
            let rules = v["rules"].as_str().ok_or("rules")?.to_owned();
            match a {
                "check" => return report(json!(s.policy_check(policy, rules)?)),
                "explain" => {
                    return report(json!(
                        s.policy_explain(policy, rules, r.target, r.network, r.port)?
                    ))
                }
                _ => {
                    let saved = s.policy_save(policy, rules)?;
                    if !saved.result.ok() {
                        return report(json!(saved.result));
                    }
                    return Ok(Report("已保存，重连后生效".into()));
                }
            }
        }
        _ => return Err("操作不可用".into()),
    }
    Ok(Done)
}

fn preference_change<'a>(settings: &Value, action: &'a str) -> Result<(&'a str, Value), String> {
    Ok(match action {
        "zh" => ("language", json!("简体中文")),
        "en" => ("language", json!("English")),
        "dark" | "light" | "system" => ("appearance", json!(action)),
        "client" | "proxy" => ("connectionMode", json!(action)),
        "autostart" | "autoSystemProxy" | "closeToTray" => (
            action,
            json!(!settings[action].as_bool().ok_or("Invalid preference")?),
        ),
        _ => return Err("Unknown preference".into()),
    })
}
#[test]
fn maps_only_supported_preferences() {
    let state = json!({"closeToTray":true});
    assert_eq!(
        preference_change(&state, "closeToTray").unwrap(),
        ("closeToTray", json!(false))
    );
    assert_eq!(
        preference_change(&state, "en").unwrap(),
        ("language", json!("English"))
    );
    assert!(preference_change(&state, "disconnectOnExit").is_err());
    assert!(preference_change(&state, "autoSystemProxy").is_err());
}

#[test]
fn preferences_survive_reload() {
    use openppp2_client_core::preferences::{
        load_preferences, save_preferences, update_setting, Preferences,
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("preferences.json");
    let mut prefs = Preferences::default();
    let old_tray = prefs.settings.close_to_tray;
    for action in ["en", "dark", "proxy", "closeToTray"] {
        let state = json!(prefs.settings);
        let (key, value) = preference_change(&state, action).unwrap();
        update_setting(&mut prefs, key, value).unwrap();
    }
    save_preferences(&path, &prefs).unwrap();
    let saved = load_preferences(&path).unwrap().settings;
    assert_eq!(saved.language, "English");
    assert_eq!(saved.appearance, "dark");
    assert_eq!(saved.connection_mode, "proxy");
    assert_ne!(saved.close_to_tray, old_tray);
}

fn recover(s: &ClientService) -> Result<Response, String> {
    let r = s.retry_recovery()?;
    if r.network_recovery_pending || r.proxy_recovery_pending || !r.message.is_empty() {
        return Err(r.message);
    }
    Ok(Response::Recovered)
}

fn new_node() -> Result<Value, String> {
    let defaults = parse(openppp2_client_core::config::default_config_string())?;
    Ok(
        json!({"name":"","subtitle":"","config":{"key":defaults["key"],"client":{"server":""}},"options":{}}),
    )
}

#[test]
fn network_and_config_survive_service_restart() {
    let dir = tempfile::tempdir().unwrap();
    let open = || {
        ClientService::new(
            dir.path().to_owned(),
            std::sync::Arc::new(crate::bridge::Bridge::default()),
        )
        .unwrap()
    };
    let s = open();
    let overrides =
        json!({"client":{"routing":{"ip":{"bypass":["192.0.2.0/24"]}}},"dns":{"ttl":45}});
    let mut config = parse(&s.bootstrap().unwrap().config).unwrap();
    config["client"]["multipath"] = json!({"enabled":false});
    for (editor, value) in [("network", &overrides), ("config", &config)] {
        execute(
            &s,
            Request {
                action: "save".into(),
                editor: editor.into(),
                draft: value.to_string(),
                page: 5,
                ..Default::default()
            },
        )
        .unwrap();
    }
    drop(s);
    let loaded = open().bootstrap().unwrap();
    assert_eq!(loaded.network_overrides, overrides);
    assert_eq!(parse(&loaded.config).unwrap(), config);
}

#[test]
fn node_form_creates_and_updates_one_record() {
    use openppp2_client_core::manual_nodes::upsert_manual_node;
    let mut nodes = vec![];
    let mut draft = new_node().unwrap();
    for name in ["First", "Updated"] {
        crate::view::merge_fields(&mut draft, "node", name, "wss://example.org/", "", false)
            .unwrap();
        let input = serde_json::from_value(draft.clone()).unwrap();
        let record = upsert_manual_node(&mut nodes, input).unwrap();
        draft["id"] = json!(record.id);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, name);
    }
}
