use crate::LegacyFields;
use openppp2_client_core::network;
use serde_json::{json, Value};

const BYPASS: &str = "/client/routing/ip/bypass";
const DNS: &str = "/client/routing/dns/rules";
const ROUTES: &str = "/client/routing/ip/routes";
const PEERS: &str = "/client/routing/ip/peer-routes";
const GEO: &str = "/geo-rules";

pub fn load(v: &Value, base: &Value) -> LegacyFields {
    let get = |path: &str| v.pointer(path).or_else(|| base.pointer(path));
    let lines = |path| {
        get(path)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|s| {
                s.as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| s.to_string())
            })
            .collect::<Vec<_>>()
            .join("\n")
            .into()
    };
    let pretty = |path, empty: &str| {
        get(path)
            .and_then(|v| serde_json::to_string_pretty(v).ok())
            .unwrap_or_else(|| empty.to_owned())
            .into()
    };
    LegacyFields {
        bypass: lines(BYPASS),
        dns: lines(DNS),
        routes: pretty(ROUTES, "[]"),
        peers: pretty(PEERS, "[]"),
        geo: pretty(GEO, "{}"),
    }
}

fn insert(root: &mut Value, path: &str, value: Value) -> Result<(), String> {
    let mut node = root;
    for part in path.trim_start_matches('/').split('/') {
        node = node
            .as_object_mut()
            .ok_or_else(|| format!("{path}: expected an object"))?
            .entry(part)
            .or_insert_with(|| json!({}));
    }
    *node = value;
    Ok(())
}

pub fn merge(v: &mut Value, base: &Value, f: &LegacyFields) -> Result<(), String> {
    let before = load(v, base);
    let mut next = v.clone();
    for (path, text, prior) in [
        (BYPASS, &f.bypass, &before.bypass),
        (DNS, &f.dns, &before.dns),
        (ROUTES, &f.routes, &before.routes),
        (PEERS, &f.peers, &before.peers),
        (GEO, &f.geo, &before.geo),
    ] {
        if text == prior {
            continue;
        }
        let value = if matches!(path, BYPASS | DNS) {
            if v.pointer(path)
                .or_else(|| base.pointer(path))
                .and_then(Value::as_array)
                .is_some_and(|items| items.iter().any(|s| !s.is_string()))
            {
                return Err(format!("{path}: edit structured entries in JSON"));
            }
            Value::Array(
                text.lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| Value::String(s.into()))
                    .collect(),
            )
        } else {
            serde_json::from_str(text).map_err(|e| format!("{path}: {e}"))?
        };
        insert(&mut next, path, value)?;
    }
    network::validate(&next)?;
    *v = next;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherited_fields_are_not_written_until_edited() {
        let base = json!({"client":{"routing":{"ip":{"bypass":["192.0.2.0/24"],"routes":[{}]}}}});
        let mut v = json!({"udp":{"dns":{"ttl":20}}});
        let mut form = load(&v, &base);
        assert_eq!(form.bypass.as_str(), "192.0.2.0/24");
        form.bypass = "".into();
        form.dns = " test.example  \r\n\r\nfoo.example ".into();
        form.peers = r#"[{"prefix":"198.51.100.0/24"}]"#.into();
        form.geo = r#"{"enabled":true}"#.into();
        merge(&mut v, &base, &form).unwrap();
        assert_eq!(v.pointer(BYPASS), Some(&json!([])));
        assert_eq!(
            v.pointer(DNS),
            Some(&json!(["test.example", "foo.example"]))
        );
        assert_eq!(
            v.pointer(PEERS),
            Some(&json!([{"prefix":"198.51.100.0/24"}]))
        );
        assert_eq!(v["geo-rules"]["enabled"], true);
        assert_eq!(v["udp"]["dns"]["ttl"], 20);
        assert!(v.pointer(ROUTES).is_none());
    }

    #[test]
    fn invalid_json_or_shape_does_not_partially_mutate_overrides() {
        for bad in ["{", "{}", "1"] {
            let mut v = json!({});
            let mut form = load(&v, &Value::Null);
            form.bypass = "192.0.2.1".into();
            form.routes = bad.into();
            assert!(merge(&mut v, &Value::Null, &form).is_err());
            assert_eq!(v, json!({}));
        }
    }
}
