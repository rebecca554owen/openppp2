use crate::NodeOptions;
use openppp2_client_core::launch_options::{append_launch_args, merge_launch_options};
use serde_json::{json, Value};
use slint::SharedString;

pub fn load(v: &Value) -> NodeOptions {
    let read = |key: &str| -> SharedString {
        match v.pointer(key) {
            Some(Value::String(s)) => s.as_str().into(),
            Some(Value::Number(n)) => n.to_string().into(),
            _ => Default::default(),
        }
    };
    let synced = v["lastSyncedAt"].as_u64().unwrap_or(0) / 1000;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let server = v["config"]["client"]["server"].as_str().unwrap_or_default();
    let (scheme, endpoint) = server.split_once("://").unwrap_or(("wss", server));
    NodeOptions {
        scheme: scheme.into(),
        endpoint: endpoint.into(),
        multipath: crate::multipath::load(&v["config"]),
        guid: read("/config/client/guid"),
        bandwidth: read("/config/client/bandwidth"),
        concurrent: read("/config/concurrent"),
        protocol: read("/config/key/protocol"),
        protocol_key: read("/config/key/protocol-key"),
        transport: read("/config/key/transport"),
        transport_key: read("/config/key/transport-key"),
        kf: read("/config/key/kf"),
        kx: read("/config/key/kx"),
        kl: read("/config/key/kl"),
        kh: read("/config/key/kh"),
        http_bind: read("/config/client/http-proxy/bind"),
        http_port: read("/config/client/http-proxy/port"),
        socks_bind: read("/config/client/socks-proxy/bind"),
        socks_port: read("/config/client/socks-proxy/port"),
        tcp_stack: read("/options/tcpStack"),
        mux: read("/options/mux"),
        mux_mode: read("/options/muxMode"),
        dns1: read("/options/dns1"),
        dns2: read("/options/dns2"),
        masked: v["config"]["key"]["masked"] == true,
        plaintext: v["config"]["key"]["plaintext"] == true,
        delta_encode: v["config"]["key"]["delta-encode"] == true,
        shuffle_data: v["config"]["key"]["shuffle-data"] == true,
        psk: v["config"]["transport-auth"]["keys"]
            .as_array()
            .is_some_and(|keys| {
                keys.iter().any(|key| {
                    key["state"] == "active"
                        && key["secret-file"].as_str().is_some_and(|s| !s.is_empty())
                })
            }),
        cached: v["cached"] == true,
        sync_error: v["error"].as_str().is_some_and(|s| !s.is_empty()),
        synced: if synced == 0 {
            "—".into()
        } else {
            format!("−{} min", now.saturating_sub(synced) / 60).into()
        },
    }
}

pub fn merge(v: &mut Value, kind: &str, f: &NodeOptions, en: bool) -> Result<(), String> {
    if kind != "node" {
        return Ok(());
    }
    let old = load(v);
    if f.scheme != old.scheme || f.endpoint != old.endpoint {
        let endpoint = f.endpoint.trim();
        let server = if endpoint.contains("://") || endpoint.is_empty() {
            endpoint.to_string()
        } else {
            format!("{}://{endpoint}", f.scheme)
        };
        let client = v
            .pointer_mut("/config/client")
            .and_then(Value::as_object_mut)
            .ok_or("Missing config.client")?;
        client.insert("server".into(), json!(server));
    }
    crate::multipath::merge(&mut v["config"], &f.multipath)?;
    for (path, before, after) in [
        ("/config/client/guid", &old.guid, &f.guid),
        ("/config/client/bandwidth", &old.bandwidth, &f.bandwidth),
        ("/config/concurrent", &old.concurrent, &f.concurrent),
        ("/config/key/protocol", &old.protocol, &f.protocol),
        (
            "/config/key/protocol-key",
            &old.protocol_key,
            &f.protocol_key,
        ),
        ("/config/key/transport", &old.transport, &f.transport),
        (
            "/config/key/transport-key",
            &old.transport_key,
            &f.transport_key,
        ),
        ("/config/key/kf", &old.kf, &f.kf),
        ("/config/key/kx", &old.kx, &f.kx),
        ("/config/key/kl", &old.kl, &f.kl),
        ("/config/key/kh", &old.kh, &f.kh),
        (
            "/config/client/http-proxy/bind",
            &old.http_bind,
            &f.http_bind,
        ),
        (
            "/config/client/http-proxy/port",
            &old.http_port,
            &f.http_port,
        ),
        (
            "/config/client/socks-proxy/bind",
            &old.socks_bind,
            &f.socks_bind,
        ),
        (
            "/config/client/socks-proxy/port",
            &old.socks_port,
            &f.socks_port,
        ),
        ("/options/tcpStack", &old.tcp_stack, &f.tcp_stack),
        ("/options/mux", &old.mux, &f.mux),
        ("/options/muxMode", &old.mux_mode, &f.mux_mode),
        ("/options/dns1", &old.dns1, &f.dns1),
        ("/options/dns2", &old.dns2, &f.dns2),
    ] {
        if before == after {
            continue;
        }
        let (parent, key) = path.rsplit_once('/').unwrap();
        let text = after.trim();
        let mut object = &mut *v;
        for segment in parent[1..].split('/') {
            if object.is_null() {
                *object = json!({});
            }
            object = object
                .as_object_mut()
                .ok_or_else(|| format!("Invalid JSON object: {parent}"))?
                .entry(segment)
                .or_insert(json!({}));
        }
        if object.is_null() {
            *object = json!({});
        }
        let object = object
            .as_object_mut()
            .ok_or_else(|| format!("Invalid JSON object: {parent}"))?;
        if text.is_empty() {
            object.remove(key);
            continue;
        }
        let value = match key {
            "bandwidth" | "concurrent" | "port" | "mux" | "kf" | "kx" | "kl" | "kh" => {
                let n = text.parse::<u64>().map_err(|_| {
                    if en {
                        format!("{key} must be a nonnegative integer")
                    } else {
                        format!("{key} 必须为非负整数")
                    }
                })?;
                json!(n)
            }
            _ => json!(text),
        };
        object.insert(key.into(), value);
    }
    for (key, before, after) in [
        ("masked", old.masked, f.masked),
        ("plaintext", old.plaintext, f.plaintext),
        ("delta-encode", old.delta_encode, f.delta_encode),
        ("shuffle-data", old.shuffle_data, f.shuffle_data),
    ] {
        if before != after {
            let key_config = v
                .pointer_mut("/config/key")
                .and_then(Value::as_object_mut)
                .ok_or("Invalid config.key")?;
            key_config.insert(key.into(), json!(after));
        }
    }
    Ok(())
}

pub fn validate(v: &Value, kind: &str, en: bool) -> Result<(), String> {
    if v["name"].as_str().unwrap_or_default().trim().is_empty() {
        return Err(if en {
            "Enter a name"
        } else {
            "请输入名称"
        }
        .into());
    }
    if kind == "source" {
        let url = v["url"]
            .as_str()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if !url.starts_with("https://") && !url.starts_with("http://") {
            return Err(if en {
                "Use an HTTP or HTTPS subscription URL"
            } else {
                "订阅地址必须使用 HTTP 或 HTTPS"
            }
            .into());
        }
        return Ok(());
    }
    let config = &v["config"];
    if config.pointer("/client/multipath").is_some() {
        crate::multipath::merge(&mut config.clone(), &crate::multipath::load(config))?;
    }
    if config["concurrent"].as_u64() == Some(0) {
        return Err(if en {
            "Concurrency must be positive"
        } else {
            "并发数必须大于零"
        }
        .into());
    }
    for proxy in ["http-proxy", "socks-proxy"] {
        if let Some(listener) = config["client"].get(proxy).filter(|p| !p.is_null()) {
            if !listener["port"]
                .as_u64()
                .is_some_and(|port| (1..=65535).contains(&port))
            {
                return Err(if en {
                    format!("{proxy} port must be 1–65535")
                } else {
                    format!("{proxy} 端口必须在 1 到 65535 之间")
                });
            }
        }
    }
    let options = merge_launch_options(
        &Default::default(),
        v.get("options").filter(|v| !v.is_null()),
    )
    .map_err(|e| e.to_string())?;
    append_launch_args(&options, &mut Vec::new()).map_err(|e| e.to_string())
}

#[test]
fn endpoint_and_paths_are_saved_on_the_selected_node() {
    use slint::Model;
    let mut v = json!({"config":{"client":{"server":"tcp://example.org:443"}}});
    let mut form = load(&v);
    form.scheme = "wss".into();
    form.multipath.enabled = true;
    let mut row = form.multipath.paths.row_data(0).unwrap();
    row.present = true;
    row.host = "example.org".into();
    form.multipath.paths.set_row_data(0, row);
    merge(&mut v, "node", &form, true).unwrap();
    assert_eq!(v["config"]["client"]["server"], "wss://example.org:443");
    let path = &v["config"]["client"]["multipath"]["paths"][0];
    assert_eq!(path["connect_host"], "example.org");
    assert!(load(&v).multipath.enabled);
}

#[test]
fn form_updates_only_edited_overrides() {
    let mut v = json!({"name":"test","config":{"client":{"mappings":[]},"key":{"unknown":1}},"options":{"mux":4,"other":true}});
    let old = v.clone();
    let mut fields = load(&v);
    merge(&mut v, "node", &fields, true).unwrap();
    assert_eq!(v, old);
    fields.mux = "".into();
    fields.tcp_stack = "xtcp".into();
    fields.masked = true;
    merge(&mut v, "node", &fields, true).unwrap();
    assert_eq!(v["options"], json!({"tcpStack":"xtcp","other":true}));
    assert_eq!(v["config"]["key"], json!({"unknown":1,"masked":true}));
    assert!(validate(&v, "node", true).is_ok());
    v["options"]["mux"] = json!(65536);
    assert!(validate(&v, "node", true).is_err());
    v["options"]["mux"] = json!(0);
    v["config"]["client"]["http-proxy"] = json!({"port":0});
    assert!(validate(&v, "node", true).is_err());
}
