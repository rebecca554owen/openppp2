use crate::{MultipathFields, PathFields};
use serde_json::{json, Value};
use slint::{Model, SharedString, VecModel};
use std::{collections::HashSet, rc::Rc};

fn read(v: &Value, key: &str, fallback: &str) -> SharedString {
    match &v[key] {
        Value::Number(n) => n.to_string().into(),
        Value::String(s) => s.as_str().into(),
        Value::Null => fallback.into(),
        _ => "".into(),
    }
}

pub fn load(v: &Value) -> MultipathFields {
    let mp = &v["client"]["multipath"];
    let rows = (0..8)
        .map(|i: usize| {
            let p = &mp["paths"][i];
            PathFields {
                present: !p.is_null(),
                path_id: read(p, "id", &format!("path-{}", i + 1)),
                connections: read(p, "connections", "1"),
                by_url: p.get("url").is_some(),
                url: read(p, "url", ""),
                transport: read(p, "transport", "tcp"),
                host: read(p, "connect_host", ""),
                port: read(p, "port", "443"),
                tls: read(p, "tls_server_name", ""),
                http: read(p, "http_host", ""),
                ws_path: read(p, "ws_path", ""),
            }
        })
        .collect::<Vec<_>>();
    MultipathFields {
        enabled: mp["enabled"] == true,
        policy: read(mp, "policy", "adaptive"),
        maximum: read(mp, "max_connections", "8"),
        concurrent: read(mp, "max_concurrent_connects", "4"),
        grace: read(mp, "resume_grace_ms", "30000"),
        paths: Rc::new(VecModel::from(rows)).into(),
    }
}

fn number(label: &str, s: &str, min: u32, max: u32) -> Result<u32, String> {
    s.trim()
        .parse()
        .ok()
        .filter(|n| (min..=max).contains(n))
        .ok_or_else(|| format!("{label} ∈ {min}..{max}"))
}

fn host(s: &str) -> bool {
    (1..=255).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".:[]-".contains(&c))
}

fn ws_path(s: &str) -> bool {
    s.starts_with('/')
        && s.len() <= 2048
        && s.bytes()
            .all(|c| c.is_ascii_graphic() && !b"\\?#".contains(&c))
        && !["%0a", "%0d", "%23"]
            .iter()
            .any(|token| s.to_ascii_lowercase().contains(*token))
}

// The kernel also accepts a custom hostname[connect-IP] authority.
fn valid_url(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if url.len() > 4096 || !matches!(scheme, "tcp" | "ws" | "wss") {
        return false;
    }
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    if !path.is_empty() && !ws_path(path) {
        return false;
    }
    let (server, port) = if authority.ends_with(']') {
        (authority, None)
    } else if let Some((name, p)) = authority.rsplit_once(':') {
        (name, Some(p))
    } else {
        (authority, None)
    };
    if port.map_or(scheme == "tcp", |p| {
        !p.bytes().all(|c| c.is_ascii_digit()) || !p.parse::<u16>().is_ok_and(|n| n > 0)
    }) {
        return false;
    }
    if let Some((name, ip)) = server.split_once('[') {
        return (name.is_empty() || host(name))
            && ip
                .strip_suffix(']')
                .is_some_and(|ip| host(ip) && !ip.contains(['[', ']']));
    }
    host(server) && !server.contains([':', ']'])
}

pub fn merge(v: &mut Value, f: &MultipathFields) -> Result<(), String> {
    let original = &v["client"]["multipath"];
    if !v.is_object()
        || (!v["client"].is_null() && !v["client"].is_object())
        || (!original.is_null() && !original.is_object())
        || (!original["paths"].is_null()
            && !original["paths"]
                .as_array()
                .is_some_and(|paths| paths.len() <= 8 && paths.iter().all(Value::is_object)))
    {
        return Err("Invalid client.multipath JSON".into());
    }
    if !matches!(f.policy.as_str(), "adaptive" | "failover") {
        return Err("policy: adaptive / failover".into());
    }
    let maximum = number("max_connections", &f.maximum, 1, 32)?;
    let concurrent = number("max_concurrent_connects", &f.concurrent, 1, 8)?;
    let grace = number("resume_grace_ms", &f.grace, 1000, 30000)?;
    let mut ids = HashSet::new();
    let mut paths = vec![];
    let mut total = 0;
    for (i, row) in f.paths.iter().enumerate().filter(|(_, r)| r.present) {
        let id = row.path_id.trim();
        if !(1..=64).contains(&id.len())
            || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            || !ids.insert(id.to_owned())
        {
            return Err(format!("Path {}: invalid or duplicate ID", i + 1));
        }
        let connections = number("connections", &row.connections, 1, 32)?;
        total += connections;
        let mut p = original["paths"][i]
            .as_object()
            .cloned()
            .unwrap_or_default();
        p.insert("id".into(), json!(id));
        p.insert("connections".into(), json!(connections));
        for key in [
            "url",
            "transport",
            "connect_host",
            "port",
            "tls_server_name",
            "http_host",
            "ws_path",
        ] {
            p.remove(key);
        }
        if row.by_url {
            if !valid_url(row.url.trim()) {
                return Err(format!("Path {}: invalid URL", i + 1));
            }
            p.insert("url".into(), json!(row.url.trim()));
        } else {
            let t = row.transport.as_str();
            if !matches!(t, "tcp" | "ws" | "wss") || !host(row.host.trim()) {
                return Err(format!("Path {}: invalid endpoint", i + 1));
            }
            p.insert("transport".into(), json!(t));
            p.insert("connect_host".into(), json!(row.host.trim()));
            p.insert("port".into(), json!(number("port", &row.port, 1, 65535)?));
            if t == "wss" {
                if !host(row.tls.trim()) {
                    return Err(format!("Path {}: invalid TLS name", i + 1));
                }
                p.insert("tls_server_name".into(), json!(row.tls.trim()));
            }
            if t != "tcp" {
                if !row.http.is_empty() {
                    if !host(row.http.trim()) {
                        return Err(format!("Path {}: invalid HTTP Host", i + 1));
                    }
                    p.insert("http_host".into(), json!(row.http.trim()));
                }
                if !row.ws_path.is_empty() {
                    if !ws_path(&row.ws_path) {
                        return Err(format!("Path {}: invalid WebSocket path", i + 1));
                    }
                    p.insert("ws_path".into(), json!(row.ws_path.as_str()));
                }
            }
        }
        paths.push(Value::Object(p));
    }
    if paths.len() > 8 || (f.enabled && paths.is_empty()) {
        return Err("Enabled multipath requires 1–8 paths".into());
    }
    if total > maximum {
        return Err("Path connections exceed max_connections".into());
    }
    if original.is_null()
        && !f.enabled
        && paths.is_empty()
        && f.policy == "adaptive"
        && (maximum, concurrent, grace) == (8, 4, 30000)
    {
        return Ok(());
    }
    let mut mp = original.clone();
    mp["enabled"] = json!(f.enabled);
    mp["policy"] = json!(f.policy.as_str());
    mp["max_connections"] = json!(maximum);
    mp["max_concurrent_connects"] = json!(concurrent);
    mp["resume_grace_ms"] = json!(grace);
    mp["paths"] = Value::Array(paths);
    v["client"]["multipath"] = mp;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn edit_preserves_extensions_and_rejects_invalid_without_writing() {
        let mut v = json!({"client":{"multipath":{"enabled":true,"private_option":1,"paths":[{"id":"p","connections":2,"url":"wss://example.org/path","extra":1}]}}});
        let before = v.clone();
        let mut f = load(&v);
        f.maximum = "1".into();
        assert!(merge(&mut v, &f).is_err());
        assert_eq!(v, before);
        f.maximum = "3".into();
        let mut row = f.paths.row_data(0).unwrap();
        row.by_url = false;
        row.transport = "wss".into();
        row.host = "example.org".into();
        f.paths.set_row_data(0, row.clone());
        assert!(merge(&mut v, &f).is_err());
        row.tls = "example.org".into();
        f.paths.set_row_data(0, row);
        merge(&mut v, &f).unwrap();
        let mp = &v["client"]["multipath"];
        assert_eq!(mp["private_option"], 1);
        assert_eq!(mp["paths"][0]["extra"], 1);
        assert!(mp["paths"][0].get("url").is_none());
    }
    #[test]
    fn urls_require_safe_paths_and_tcp_ports() {
        assert!(valid_url("wss://example.org[192.0.2.1]/test"));
        assert!(valid_url("tcp://[::1]:443"));
        for bad in [
            "tcp://example.org",
            "ws://example.org:0",
            "wss://example.org/%0D",
            "ws://example.org/a?b",
        ] {
            assert!(!valid_url(bad));
        }
    }
}
