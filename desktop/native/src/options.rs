use crate::{AppWindow, OptionFields};
use openppp2_client_core::{launch_options, network, service::BootstrapPayload};
use serde_json::{json, Value};

fn fields(v: &Value, base: &Value) -> OptionFields {
    let get = |p: &str| v.pointer(p).or_else(|| base.pointer(p));
    let bind = |p: &str| get(p).and_then(Value::as_str).unwrap_or("127.0.0.1").into();
    let port = |p: &str, default: u64| {
        get(p)
            .and_then(Value::as_u64)
            .unwrap_or(default)
            .to_string()
            .into()
    };
    let text = |k: &str| v[k].as_str().unwrap_or_default().into();
    let flag = |key: &str, default: bool| get(key).and_then(Value::as_bool).unwrap_or(default);
    let upstream = |key: &str, default: &str| match get(key) {
        Some(Value::String(s)) => s.as_str().into(),
        Some(value) if value.is_object() || value.is_array() => value.to_string().into(),
        _ => default.into(),
    };
    OptionFields {
        domestic: upstream("/dns/servers/domestic", "doh.pub"),
        foreign: upstream("/dns/servers/foreign", "cloudflare"),
        cache: flag("/udp/dns/cache", true),
        ttl: port("/udp/dns/ttl", 60),
        verify: flag("/dns/tls/verify-peer", true),
        intercept: flag("/dns/intercept-unmatched", true),
        ecs: flag("/dns/ecs/enabled", false),
        ecs_ip: get("/dns/ecs/override-ip")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .into(),
        fake: flag("/dns/fake-ip/enabled", false),
        pool: get("/dns/fake-ip/range")
            .and_then(Value::as_str)
            .unwrap_or("198.18.0.1/16")
            .into(),
        stun: get("/dns/stun/candidates")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ")
            .into(),
        http_bind: bind("/client/http-proxy/bind"),
        socks_bind: bind("/client/socks-proxy/bind"),
        http_port: port("/client/http-proxy/port", 8080),
        socks_port: port("/client/socks-proxy/port", 1080),
        p2p: get("/p2p/enabled").and_then(Value::as_bool).unwrap_or(true),
        direct: get("/p2p/mode").and_then(Value::as_str) == Some("direct-preferred"),
        tun_ip: text("tunIp"),
        tun_mask: text("tunMask"),
        tun_ipv6: text("tunIpv6"),
        gateway: text("gateway"),
        dns1: text("dns1"),
        dns2: text("dns2"),
        tcp_stack: text("tcpStack"),
        mux: v["mux"].as_u64().unwrap_or_default().to_string().into(),
        mux_mode: v["muxMode"].as_str().unwrap_or("compat").into(),
        mux_turbo: v["muxTurbo"] == true,
        vnet: v["vnet"] == true,
        block_quic: v["blockQuic"] == true,
        static_mode: v["staticMode"] == true,
        proxy_subnet: v["proxySubnet"] != false,
        proxy_internet: v["proxyInternet"] != false,
        forwards: text("proxyForwards"),
    }
}

fn parse_upstream(text: &str) -> Result<Value, String> {
    let s = text.trim();
    if s.is_empty() {
        return Err("DNS upstream is required".into());
    }
    if !s.starts_with(['{', '[']) || s.parse::<std::net::SocketAddr>().is_ok() {
        return Ok(json!(s));
    }
    let value: Value = serde_json::from_str(s).map_err(|_| "Invalid DNS upstream JSON")?;
    let valid = |entry: &Value| {
        entry.as_str().is_some_and(|v| !v.trim().is_empty())
            || ["protocol", "url", "hostname", "address"]
                .iter()
                .any(|key| entry[*key].as_str().is_some_and(|v| !v.trim().is_empty()))
    };
    if value.as_array().map_or_else(
        || valid(&value),
        |list| !list.is_empty() && list.iter().all(valid),
    ) {
        Ok(value)
    } else {
        Err("Invalid DNS upstream".into())
    }
}

fn merge_dns(v: &mut Value, f: &OptionFields, old: &OptionFields) -> Result<(), String> {
    // Avoid indexing malformed nested JSON objects while applying a form edit.
    for path in [
        "/dns/servers",
        "/dns/ecs",
        "/dns/tls",
        "/dns/fake-ip",
        "/dns/stun",
        "/udp/dns",
    ] {
        if v.pointer(path).is_some_and(|value| !value.is_object()) {
            return Err(format!("{path} must be an object"));
        }
    }
    if f.domestic != old.domestic {
        v["dns"]["servers"]["domestic"] = parse_upstream(&f.domestic)?;
    }
    if f.foreign != old.foreign {
        v["dns"]["servers"]["foreign"] = parse_upstream(&f.foreign)?;
    }
    if f.cache != old.cache {
        v["udp"]["dns"]["cache"] = json!(f.cache);
    }
    if f.ttl != old.ttl {
        v["udp"]["dns"]["ttl"] = json!(f
            .ttl
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|n| *n <= i32::MAX as u32)
            .ok_or("Invalid DNS TTL")?);
    }
    if f.verify != old.verify {
        v["dns"]["tls"]["verify-peer"] = json!(f.verify);
    }
    if f.intercept != old.intercept {
        v["dns"]["intercept-unmatched"] = json!(f.intercept);
    }
    if f.ecs != old.ecs {
        v["dns"]["ecs"]["enabled"] = json!(f.ecs);
    }
    if f.ecs_ip != old.ecs_ip {
        v["dns"]["ecs"]["override-ip"] = json!(f.ecs_ip.trim());
    }
    if f.fake != old.fake {
        v["dns"]["fake-ip"]["enabled"] = json!(f.fake);
    }
    if f.pool != old.pool {
        v["dns"]["fake-ip"]["range"] = json!(f.pool.trim());
    }
    if f.stun != old.stun {
        v["dns"]["stun"]["candidates"] = json!(f
            .stun
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>());
    }
    Ok(())
}

fn merge(kind: &str, v: &mut Value, base: &Value, f: &OptionFields) -> Result<(), String> {
    let old = fields(v, base);
    if kind == "network" {
        network::validate(v)?;
        merge_dns(v, f, &old)?;
        for (name, bind, port, old_bind, old_port) in [
            (
                "http-proxy",
                &f.http_bind,
                &f.http_port,
                &old.http_bind,
                &old.http_port,
            ),
            (
                "socks-proxy",
                &f.socks_bind,
                &f.socks_port,
                &old.socks_bind,
                &old.socks_port,
            ),
        ] {
            if bind != old_bind || port != old_port {
                let n = port
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| "Proxy port must be 1..65535")?;
                v["client"][name]["bind"] = json!(bind.trim());
                v["client"][name]["port"] = json!(n);
            }
        }
        if f.p2p != old.p2p {
            v["p2p"]["enabled"] = json!(f.p2p);
        }
        if f.direct != old.direct {
            v["p2p"]["mode"] = json!(if f.direct {
                "direct-preferred"
            } else {
                "relay"
            });
        }
        return network::validate(v);
    }
    if !v.is_object() {
        return Err("Expected a JSON object".into());
    }
    for (key, value, prior) in [
        ("tunIp", &f.tun_ip, &old.tun_ip),
        ("tunMask", &f.tun_mask, &old.tun_mask),
        ("gateway", &f.gateway, &old.gateway),
        ("tunIpv6", &f.tun_ipv6, &old.tun_ipv6),
        ("dns1", &f.dns1, &old.dns1),
        ("dns2", &f.dns2, &old.dns2),
        ("tcpStack", &f.tcp_stack, &old.tcp_stack),
        ("muxMode", &f.mux_mode, &old.mux_mode),
        ("proxyForwards", &f.forwards, &old.forwards),
    ] {
        if value != prior {
            v[key] = json!(value.trim());
        }
    }
    for (key, value, prior) in [
        ("muxTurbo", f.mux_turbo, old.mux_turbo),
        ("vnet", f.vnet, old.vnet),
        ("blockQuic", f.block_quic, old.block_quic),
        ("staticMode", f.static_mode, old.static_mode),
        ("proxySubnet", f.proxy_subnet, old.proxy_subnet),
        ("proxyInternet", f.proxy_internet, old.proxy_internet),
    ] {
        if value != prior {
            v[key] = json!(value);
        }
    }
    if f.mux != old.mux {
        v["mux"] = json!(f
            .mux
            .trim()
            .parse::<u16>()
            .map_err(|_| "MUX must be 0..65535")?);
    }
    launch_options::append_launch_args(
        &serde_json::from_value(v.clone()).map_err(|e| e.to_string())?,
        &mut vec![],
    )
    .map_err(|e| e.to_string())
}

fn base_config(snapshot: Option<&BootstrapPayload>) -> Value {
    snapshot
        .and_then(|b| serde_json::from_str(&b.config).ok())
        .unwrap_or_default()
}

pub fn load(w: &AppWindow, kind: &str, text: &str, snapshot: Option<&BootstrapPayload>) {
    w.set_settings_kind(kind.into());
    w.set_option_raw(true);
    if matches!(kind, "network" | "launch") {
        if let Ok(v) = serde_json::from_str::<Value>(text) {
            if v.is_object() {
                let base = base_config(snapshot);
                if kind == "network" {
                    w.set_legacy_fields(crate::legacy::load(&v, &base));
                }
                w.set_option_fields(fields(&v, &base));
                w.set_option_raw(false);
            }
        }
    }
}

pub fn sync(
    w: &AppWindow,
    kind: &str,
    text: &str,
    snapshot: Option<&BootstrapPayload>,
    toggle: bool,
) -> Result<String, String> {
    if !matches!(kind, "network" | "launch" | "config") {
        return Ok(text.to_owned());
    }
    let mut v: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let base = base_config(snapshot);
    if !v.is_object() {
        return Err("Expected a JSON object".into());
    }
    if kind != "config" {
        let form = if w.get_option_raw() {
            fields(&v, &base)
        } else {
            w.get_option_fields()
        };
        merge(kind, &mut v, &base, &form)?;
        if kind == "network" {
            if !w.get_option_raw() && !w.get_policy_enabled() {
                crate::legacy::merge(&mut v, &base, &w.get_legacy_fields())?;
                network::validate(&v)?;
            }
            w.set_legacy_fields(crate::legacy::load(&v, &base));
        }
        w.set_option_fields(fields(&v, &base));
    }
    let draft = serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?;
    w.set_settings_draft(draft.clone().into());
    if toggle {
        w.set_option_raw(!w.get_option_raw());
        w.set_notice("".into());
    }
    Ok(draft)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dns_edits_preserve_structured_and_inherited_values() {
        let base = json!({"dns":{"servers":{"foreign":[{"address":"192.0.2.10"},"cloudflare"]}}});
        let mut v = json!({"dns":{"tls":{"verify-peer":false}}});
        let mut f = fields(&v, &base);
        assert!(!f.verify);
        assert_eq!(
            parse_upstream(&f.foreign).unwrap(),
            base["dns"]["servers"]["foreign"]
        );
        f.domestic = "alidns".into();
        f.ttl = "120".into();
        f.verify = true;
        f.ecs = true;
        f.ecs_ip = "192.0.2.1".into();
        f.fake = true;
        f.pool = "198.18.0.0/15".into();
        f.stun = "a.invalid:7000, b.invalid:7001".into();
        merge("network", &mut v, &base, &f).unwrap();
        assert_eq!(v["dns"]["servers"], json!({"domestic":"alidns"}));
        assert_eq!(v["udp"]["dns"], json!({"ttl":120}));
        let next = fields(&v, &base);
        assert!(next.verify && next.ecs && next.fake);
        assert_eq!(next.ecs_ip, f.ecs_ip);
        assert_eq!(next.pool, f.pool);
        assert_eq!(next.stun, f.stun);
        assert_eq!(next.foreign, f.foreign);
    }
    #[test]
    fn dns_rejects_invalid_inputs_without_panicking() {
        let mut v = json!({});
        let mut f = fields(&v, &Value::Null);
        f.ttl = "-1".into();
        assert!(merge("network", &mut v, &Value::Null, &f).is_err());
        assert!(parse_upstream("[]").is_err());
        assert!(parse_upstream("{}").is_err());
        assert_eq!(parse_upstream("[::1]:53").unwrap(), json!("[::1]:53"));
        let mut malformed = json!({"dns":{"tls":1}});
        let mut f = fields(&malformed, &Value::Null);
        f.verify = false;
        assert!(merge("network", &mut malformed, &Value::Null, &f).is_err());
    }
    #[test]
    fn preserve_inherited_listeners_and_unrelated_overrides() {
        let base = json!({"client":{"http-proxy":{"bind":"::1","port":8888}}});
        let mut v = json!({"udp":{"dns":{"ttl":20}}});
        let mut f = fields(&v, &base);
        assert_eq!(f.http_port.as_str(), "8888");
        f.http_port = "8000".into();
        f.direct = true;
        merge("network", &mut v, &base, &f).unwrap();
        assert_eq!(
            v,
            json!({"client":{"http-proxy":{"bind":"::1","port":8000}},"udp":{"dns":{"ttl":20}},"p2p":{"mode":"direct-preferred"}})
        );
        f.socks_bind = "0.0.0.0".into();
        assert!(merge("network", &mut v, &base, &f).is_err());
    }
    #[test]
    fn launch_edits_validate_and_keep_unset_fields_absent() {
        let mut v = json!({"extra":7});
        let mut f = fields(&v, &Value::Null);
        f.mux = "4".into();
        f.proxy_subnet = false;
        merge("launch", &mut v, &Value::Null, &f).unwrap();
        assert_eq!(v, json!({"extra":7,"mux":4,"proxySubnet":false}));
        f.forwards = "80:65536".into();
        assert!(merge("launch", &mut v, &Value::Null, &f).is_err());
    }
}
