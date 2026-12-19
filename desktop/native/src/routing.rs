use super::{AppWindow, RoutingOptions, RuleRow};
use serde_json::{json, Value};
use slint::VecModel;
use std::rc::Rc;

const ACTIONS: [&str; 3] = ["direct", "proxy", "reject"];
const LAN: [&str; 3] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];

fn token(s: &str) -> &str {
    s.split_once(" #")
        .or_else(|| s.split_once("\t#"))
        .map_or(s, |(s, _)| s.trim_end())
}

fn ipv4_range(s: &str) -> bool {
    s.split_once('/').is_some_and(|(ip, bits)| {
        ip.parse::<std::net::Ipv4Addr>().is_ok() && bits.parse::<u8>().is_ok_and(|b| b <= 32)
    })
}

fn validate(s: &str, policy: &Value) -> Result<(), String> {
    let s = token(s.trim());
    let valid = if let Some(set) = s.strip_prefix("set:") {
        if !policy["rule-sets"].get(set).is_some_and(Value::is_object) {
            return Err("未知规则集 / Unknown rule set".into());
        }
        !set.is_empty()
            && set
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    } else if let Some(re) = s.strip_prefix("regexp:") {
        !re.is_empty()
    } else if let Some(kw) = s.strip_prefix("keyword:") {
        !kw.is_empty() && !kw.contains('#') && !kw.contains(char::is_whitespace)
    } else if s.contains('/') {
        ipv4_range(s)
    } else {
        let domain = s
            .strip_prefix("*.")
            .or_else(|| s.strip_prefix('='))
            .unwrap_or(s);
        domain.len() <= 253
            && domain.split('.').all(|p| {
                !p.is_empty()
                    && p.len() <= 63
                    && !p.starts_with('-')
                    && !p.ends_with('-')
                    && p.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            })
    };
    if valid {
        Ok(())
    } else {
        Err("无效的规则 / Invalid rule".into())
    }
}

fn rules(raw: &str) -> Vec<RuleRow> {
    let mut action = "";
    let mut rows = Vec::new();
    for (index, line) in raw.lines().enumerate() {
        let text = line.trim();
        if text.starts_with('[') && text.ends_with(']') {
            action = text[1..text.len() - 1].trim();
            continue;
        }
        if !ACTIONS.contains(&action) || text.is_empty() {
            continue;
        }
        let off = text.strip_prefix("# off:");
        if off.is_none() && text.starts_with('#') {
            continue;
        }
        let token = off.unwrap_or(text).trim();
        if token.is_empty() {
            continue;
        }
        rows.push(RuleRow {
            line: index as i32,
            action: action.into(),
            body: token.into(),
            active: off.is_none(),
        });
    }
    rows
}

fn change(raw: &str, cmd: &str, index: i32, action: &str, input: &str) -> Result<String, String> {
    let eol = if raw.contains("\r\n") { "\r\n" } else { "\n" };
    let mut lines: Vec<String> = raw.split_inclusive('\n').map(String::from).collect();
    let body = input.trim();
    if matches!(cmd, "add" | "replace")
        && (body.is_empty() || body.contains(['\r', '\n', '\0']) || body.starts_with(['[', '#']))
    {
        return Err("Invalid rule".into());
    }
    if cmd == "add" {
        if !ACTIONS.contains(&action) {
            return Err("Invalid action".into());
        }
        let header = format!("[{action}]");
        let pos = lines.iter().rposition(|line| line.trim() == header);
        let at = if let Some(pos) = pos {
            (pos + 1..lines.len())
                .find(|&i| lines[i].trim().starts_with('['))
                .unwrap_or(lines.len())
        } else {
            let pos = lines
                .iter()
                .position(|line| {
                    let t = line.trim();
                    t.starts_with('[')
                        && t.ends_with(']')
                        && !ACTIONS.contains(&t[1..t.len() - 1].trim())
                })
                .unwrap_or(lines.len());
            if pos > 0 && !lines[pos - 1].ends_with('\n') {
                lines[pos - 1].push_str(eol);
            }
            lines.insert(pos, format!("{header}{eol}"));
            pos + 1
        };
        if at > 0 && !lines[at - 1].ends_with('\n') {
            lines[at - 1].push_str(eol)
        }
        lines.insert(at, format!("{body}{eol}"));
    } else {
        let row = rules(raw)
            .into_iter()
            .find(|r| r.line == index)
            .ok_or("Select a rule")?;
        let idx = index as usize;
        if cmd == "replace" && !action.is_empty() && row.action.as_str() != action {
            let removed = change(raw, "remove", index, "", "")?;
            let added = change(&removed, "add", -1, action, body)?;
            if row.active {
                return Ok(added);
            }
            let moved = rules(&added)
                .into_iter()
                .rev()
                .find(|r| r.action.as_str() == action && r.body.as_str() == body)
                .ok_or("Missing moved rule")?;
            return change(&added, "toggle", moved.line, "", "");
        }
        let old = &lines[idx];
        let end = &old[old.trim_end_matches(['\r', '\n']).len()..];
        let indent = &old[..old.len() - old.trim_start().len()];
        match cmd {
            "remove" => {
                lines.remove(idx);
            }
            "toggle" | "replace" => {
                let active = if cmd == "toggle" {
                    !row.active
                } else {
                    row.active
                };
                let prefix = if active { "" } else { "# off: " };
                let value = if cmd == "replace" {
                    body
                } else {
                    row.body.as_str()
                };
                lines[idx] = format!("{indent}{prefix}{value}{end}");
            }
            _ => return Err("Invalid command".into()),
        }
    }
    Ok(lines.concat())
}

fn default_line(raw: &str) -> Option<(&str, &str)> {
    raw.lines()
        .take_while(|line| !line.trim_start().starts_with('['))
        .find_map(|line| {
            let mut words = line.split_whitespace();
            if words.next()? != "default" {
                return None;
            }
            let action = words.next()?;
            ACTIONS.contains(&action).then_some((line, action))
        })
}

fn quick_options(raw: &str, policy: &Value, mut o: RoutingOptions) -> RoutingOptions {
    let rows = rules(raw);
    let on = |name: &str| {
        rows.iter()
            .any(|r| r.active && r.action == "direct" && token(&r.body) == name)
    };
    let source = |id: &str| {
        let value = &policy["rule-sets"][id]["source"];
        value["url"]
            .as_str()
            .or_else(|| value["path"].as_str())
            .unwrap_or_default()
            .into()
    };
    o.fallback = default_line(raw).map_or("proxy", |(_, v)| v).into();
    o.lan = LAN.iter().all(|name| on(name));
    o.geosite = on("set:geosite-cn");
    o.geoip = on("set:geoip-cn");
    o.site_source = source("geosite-cn");
    o.ip_source = source("geoip-cn");
    o.pool = policy["dns"]["fake-ip"]["range"]
        .as_str()
        .unwrap_or("198.18.0.0/16")
        .into();
    o.text = raw.into();
    o.quick_dirty = false;
    o.text_dirty = false;
    o.resolver_dirty = false;
    if o.network.is_empty() {
        o.network = "tcp".into()
    }
    o
}

fn ensure_direct(raw: &str, pattern: &str, wanted: bool) -> Result<String, String> {
    let rows = rules(raw);
    let matches = rows
        .iter()
        .filter(|r| token(&r.body) == pattern && r.action == "direct");
    if !wanted {
        let mut result = raw.to_owned();
        for r in matches.rev().filter(|r| r.active) {
            result = change(&result, "remove", r.line, "", "")?;
        }
        return Ok(result);
    }
    if matches.clone().any(|r| r.active) {
        return Ok(raw.into());
    }
    if let Some(r) = matches.clone().next() {
        return change(raw, "toggle", r.line, "", "");
    }
    if let Some(r) = rows.iter().find(|r| r.active && token(&r.body) == pattern) {
        return change(raw, "replace", r.line, "direct", &r.body);
    }
    change(raw, "add", -1, "direct", pattern)
}

fn quick(raw: &str, policy: &mut Value, o: &RoutingOptions) -> Result<String, String> {
    if !ACTIONS.contains(&o.fallback.as_str()) || !policy.is_object() {
        return Err("Load a template first / 请先加载模板".into());
    }
    let mut next = if let Some((line, old)) = default_line(raw) {
        let start = line.as_ptr() as usize - raw.as_ptr() as usize;
        format!(
            "{}{}{}",
            &raw[..start],
            line.replacen(old, &o.fallback, 1),
            &raw[start + line.len()..]
        )
    } else {
        format!(
            "default {}{}{raw}",
            o.fallback,
            if raw.contains("\r\n") { "\r\n" } else { "\n" }
        )
    };
    for subnet in LAN {
        next = ensure_direct(&next, subnet, o.lan)?;
    }
    for (kind, enabled, source) in [
        ("geosite", o.geosite, o.site_source.trim()),
        ("geoip", o.geoip, o.ip_source.trim()),
    ] {
        let id = format!("{kind}-cn");
        let rule = format!("set:{id}");
        next = ensure_direct(&next, &rule, enabled)?;
        if !enabled {
            if !next.lines().any(|line| token(line.trim()) == rule) {
                if let Some(sets) = policy["rule-sets"].as_object_mut() {
                    sets.remove(&id);
                }
            }
            continue;
        }
        let lowercase = source.to_ascii_lowercase();
        let url = lowercase.starts_with("https://");
        if source.is_empty() || (source.contains("://") && (!url || source.len() <= 8)) {
            return Err(format!(
                "{kind}: 文件路径或 HTTPS 地址 / File path or HTTPS URL required"
            ));
        }
        if !policy["rule-sets"].is_null() && !policy["rule-sets"].is_object() {
            return Err("Invalid rule-sets".into());
        }
        let entry = &mut policy["rule-sets"][&id];
        if entry.is_null() {
            *entry = json!({"tag":"cn"});
        }
        if !entry.is_object() {
            return Err("Invalid rule set".into());
        }
        let dat = lowercase
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .ends_with(".dat");
        entry["format"] = json!(format!("{kind}-{}", if dat { "dat" } else { "text" }));
        entry["source"] = if url {
            json!({"url":source})
        } else {
            json!({"path":source})
        };
    }
    if policy["rule-sets"]
        .as_object()
        .is_some_and(|s| s.is_empty())
    {
        policy.as_object_mut().unwrap().remove("rule-sets");
    }
    Ok(next)
}

fn set_rows(w: &AppWindow, raw: &str) {
    let query = w.get_query().trim().to_lowercase();
    let filter = w.get_routing_options().filter;
    let mut rows = rules(raw);
    rows.retain(|r| {
        (filter.is_empty() || r.action == filter) && r.body.to_lowercase().contains(&query)
    });
    w.set_rule_rows(Rc::new(VecModel::from(rows)).into());
}

pub fn refresh(w: &AppWindow, text: &str) -> Result<(), String> {
    let draft: Value = serde_json::from_str(text).map_err(|e| format!("{e}"))?;
    let raw = draft["rules"].as_str().ok_or("Missing rules")?;
    let dns = &draft["policy"]["dns"];
    let names: Vec<slint::SharedString> = dns["resolvers"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.keys())
        .map(|s| s.as_str().into())
        .collect();
    if !names.contains(&w.get_dns_name()) {
        w.set_dns_name(names.first().cloned().unwrap_or_default());
    }
    w.set_dns_names(Rc::new(VecModel::from(names)).into());
    w.set_dns_mode(dns["mode"].as_str().unwrap_or("auto").into());
    select_dns(w, dns);
    w.set_routing_options(quick_options(
        raw,
        &draft["policy"],
        w.get_routing_options(),
    ));
    set_rows(w, raw);
    w.set_rule_line(-1);
    w.set_rule_body("".into());
    Ok(())
}

fn select_dns(w: &AppWindow, dns: &Value) {
    let resolver = &dns["resolvers"][w.get_dns_name().as_str()];
    w.set_dns_via(resolver["via"].as_str().unwrap_or("direct").into());
    let lines = resolver["servers"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|v| {
            v.as_str()
                .map(String::from)
                .unwrap_or_else(|| v.to_string())
        })
        .collect::<Vec<_>>();
    w.set_dns_servers(lines.join("\n").into());
}

fn update_dns(
    dns: &mut Value,
    name: &str,
    mode: &str,
    via: &str,
    text: &str,
) -> Result<(), String> {
    if !matches!(mode, "auto" | "real" | "fake-ip") || !matches!(via, "direct" | "proxy") {
        return Err("Invalid DNS mode or egress".into());
    }
    let mut servers = vec![];
    for line in text.lines().map(str::trim).filter(|s| !s.is_empty()) {
        if line.starts_with('{') {
            let obj: Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
            if obj["uri"].as_str().unwrap_or_default().trim().is_empty() {
                return Err("Missing DNS URI".into());
            }
            servers.push(obj);
        } else {
            servers.push(Value::String(line.into()))
        }
    }
    if servers.is_empty() {
        return Err("Missing DNS servers".into());
    }
    let resolver = dns
        .get_mut("resolvers")
        .and_then(|r| r.get_mut(name))
        .and_then(Value::as_object_mut)
        .ok_or("Unknown resolver")?;
    resolver.insert("servers".into(), Value::Array(servers));
    resolver.insert("via".into(), Value::String(via.into()));
    dns["mode"] = Value::String(mode.into());
    Ok(())
}

pub fn dns(w: &AppWindow, cmd: &str) -> Result<(), String> {
    if cmd == "select" {
        let draft: Value =
            serde_json::from_str(w.get_policy_draft().as_str()).map_err(|e| e.to_string())?;
        select_dns(w, &draft["policy"]["dns"]);
        return Ok(());
    }
    flush(w)
}

pub fn flush(w: &AppWindow) -> Result<(), String> {
    let o = w.get_routing_options();
    if w.get_raw_policy() || !(o.text_dirty || o.quick_dirty || o.resolver_dirty) {
        return Ok(());
    }
    let mut draft: Value =
        serde_json::from_str(w.get_policy_draft().as_str()).map_err(|e| e.to_string())?;
    if o.text_dirty && o.quick_dirty {
        return Err("请先应用文本修改 / Apply rule text first".into());
    }
    if o.text_dirty {
        draft["rules"] = json!(o.text.as_str());
    }
    if o.quick_dirty {
        let raw = draft["rules"].as_str().unwrap_or_default().to_string();
        draft["rules"] = json!(quick(&raw, &mut draft["policy"], &o)?);
    }
    if o.resolver_dirty {
        let dns = draft
            .get_mut("policy")
            .and_then(|v| v.get_mut("dns"))
            .ok_or("Load policy first")?;
        if w.get_prefs().proxy && w.get_dns_mode() == "fake-ip" {
            return Err("Fake-IP 需要 TUN / Fake-IP requires TUN".into());
        }
        if w.get_dns_mode() != "real"
            && dns["fake-ip"]["range"].as_str().unwrap_or("198.18.0.0/16") != o.pool.trim()
        {
            if !ipv4_range(o.pool.trim()) {
                return Err("无效地址池 / Invalid IPv4 pool".into());
            }
            if !dns["fake-ip"].is_null() && !dns["fake-ip"].is_object() {
                return Err("Invalid Fake-IP settings".into());
            }
            dns["fake-ip"]["range"] = json!(o.pool.trim());
        }
        update_dns(
            dns,
            w.get_dns_name().as_str(),
            w.get_dns_mode().as_str(),
            w.get_dns_via().as_str(),
            w.get_dns_servers().as_str(),
        )?;
    }
    let text = serde_json::to_string_pretty(&draft).unwrap();
    refresh(w, &text)?;
    w.set_policy_draft(text.into());
    w.set_policy_output("".into());
    Ok(())
}

#[test]
fn dns_updates_only_selected_resolver() {
    use serde_json::json;
    let mut d = json!({"resolvers":{"a":{"via":"proxy","servers":["cloudflare"]},"b":{"via":"direct","servers":["local"]}},"fake-ip":{"range":"198.18.0.0/16"}});
    let original = d.clone();
    for invalid in ["", "{}", "{"] {
        assert!(update_dns(&mut d, "a", "auto", "direct", invalid).is_err());
        assert_eq!(d, original);
    }
    update_dns(&mut d,"a","real","direct","udp://1.1.1.1:53\n{\"uri\":\"https://example.org/dns-query\",\"addresses\":[\"192.0.2.1\"]}").unwrap();
    assert_eq!(d["mode"], "real");
    assert_eq!(
        d["resolvers"]["a"]["servers"][1]["addresses"][0],
        "192.0.2.1"
    );
    assert_eq!(d["resolvers"]["b"], original["resolvers"]["b"]);
    assert_eq!(d["fake-ip"], original["fake-ip"]);
}

pub fn apply(w: &AppWindow, cmd: &str) -> Result<(), String> {
    if cmd == "filter" {
        let o = w.get_routing_options();
        set_rows(w, &o.text);
        return Ok(());
    }
    if cmd == "flush" {
        return flush(w);
    }
    if let Some(tab) = cmd.strip_prefix("tab:") {
        flush(w)?;
        let mut options = w.get_routing_options();
        options.tab = tab.parse().map_err(|_| "Invalid tab")?;
        w.set_routing_options(options);
        return Ok(());
    }
    let mut draft: Value =
        serde_json::from_str(w.get_policy_draft().as_str()).map_err(|e| format!("{e}"))?;
    let raw = draft["rules"].as_str().ok_or("Missing rules")?;
    if matches!(cmd, "add" | "replace") {
        validate(&w.get_rule_body(), &draft["policy"])?;
    }
    let next = change(
        raw,
        cmd,
        w.get_rule_line(),
        w.get_rule_action().as_str(),
        w.get_rule_body().as_str(),
    )?;
    draft["rules"] = Value::String(next);
    let text = serde_json::to_string_pretty(&draft).unwrap();
    refresh(w, &text)?;
    w.set_policy_draft(text.into());
    w.set_policy_output("".into());
    Ok(())
}

#[test]
fn options_round_trip_and_rule_validation() {
    let raw =
        "default direct # preserve\r\n[proxy]\r\n # off: a.test\r\n[dns:local]\r\nlocalhost\r\n";
    let mut policy = json!({"version":2});
    let mut o = quick_options(raw, &policy, RoutingOptions::default());
    o.fallback = "proxy".into();
    o.geosite = true;
    o.lan = true;
    assert!(quick(raw, &mut policy, &o).is_err());
    o.site_source = "sites.DAT".into();
    let edited = quick(raw, &mut policy, &o).unwrap();
    assert!(edited.starts_with("default proxy # preserve\r\n"));
    assert!(edited.ends_with("[dns:local]\r\nlocalhost\r\n"));
    assert_eq!(policy["rule-sets"]["geosite-cn"]["format"], "geosite-dat");
    assert_eq!(quick(&edited, &mut policy, &o).unwrap(), edited);
    assert!(validate("set:geosite-cn", &policy).is_ok());
    assert!(validate("set:missing", &policy).is_err());
    assert!(validate("192.0.2.1/33", &policy).is_err());
    assert!(validate("https://example.org", &policy).is_err());
    let moved = change(raw, "replace", 2, "direct", "new.test").unwrap();
    assert!(moved.contains("[direct]\r\n# off: new.test"));
}

#[test]
fn preserves_order_and_dns() {
    let original =
        "default proxy\r\n[direct]\r\n  a.org # note\r\n  a.org # note\r\n[dns:local]\r\nfoo\r\n";
    let disabled = change(original, "toggle", 3, "", "").unwrap();
    assert_eq!(disabled.matches("# off:").count(), 1);
    assert_eq!(change(&disabled, "toggle", 3, "", "").unwrap(), original);
    let added = change(original, "add", -1, "direct", "=b.org").unwrap();
    assert!(added.contains("=b.org\r\n[dns:local]"));
    assert_eq!(change(&added, "remove", 4, "", "").unwrap(), original);
    assert!(change(original, "remove", 5, "", "").is_err());
    assert!(change(original, "add", 0, "proxy", "x\n[reject]").is_err());
}
#[test]
fn edit_disabled_and_append_section() {
    let changed = change(
        "[proxy]\n# off: example.org",
        "replace",
        1,
        "",
        "*.example.org",
    )
    .unwrap();
    assert_eq!(changed, "[proxy]\n# off: *.example.org");
    assert_eq!(
        change(&changed, "add", -1, "reject", "keyword:ads").unwrap(),
        format!("{changed}\n[reject]\nkeyword:ads\n")
    );
}
#[test]
#[ignore = "requires an explicitly selected Windows policy kernel"]
fn kernel_accepts_dns_form_and_rule_edits() {
    use openppp2_client_core::policy::{explain_args, run, Staging, OFFLINE_TIMEOUT};
    let exe = std::path::PathBuf::from(std::env::var_os("OPENPPP2_TEST_KERNEL").unwrap());
    let dir = tempfile::tempdir().unwrap();
    let stage = Staging::new(&dir.path().join("staging")).unwrap();
    let out = stage.path("out");
    let init = run(
        &exe,
        &[
            "init".into(),
            "--out".into(),
            out.to_string_lossy().into_owned(),
            "--template".into(),
            "proxy-all".into(),
            "--runtime".into(),
            "tun".into(),
        ],
        OFFLINE_TIMEOUT,
    )
    .unwrap();
    assert!(init.ok());
    let draft = stage.read_output("out").unwrap();
    let mut policy = draft.policy.unwrap();
    let dns = &mut policy["dns"];
    let name = dns["resolvers"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    update_dns(dns, &name, "real", "direct", "udp://1.1.1.1:53").unwrap();
    let rules = change(&draft.rules, "add", -1, "direct", "=service.example").unwrap();
    let config = stage
        .write_draft(&policy, &rules, &dir.path().join("policy"))
        .unwrap();
    let check = run(
        &exe,
        &[
            "check".into(),
            "--config".into(),
            config.to_string_lossy().into_owned(),
            "--runtime".into(),
            "tun".into(),
        ],
        OFFLINE_TIMEOUT,
    )
    .unwrap();
    assert!(check.ok(), "{}", check.summary());
    let args = explain_args(&config, "tun", "service.example", "tcp", Some(443)).unwrap();
    let report = run(&exe, &args, OFFLINE_TIMEOUT).unwrap();
    assert!(report.ok(), "{}", report.summary());
}
