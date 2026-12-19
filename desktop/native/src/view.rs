use super::*;
use openppp2_client_core::{manual_nodes::NodeSource, service::BootstrapPayload};
use serde_json::{json, Value};
use slint::{Color, ModelRc, SharedString, VecModel};
use std::rc::Rc;

fn model<T: Clone + 'static>(items: Vec<T>) -> ModelRc<T> {
    Rc::new(VecModel::from(items)).into()
}
fn strings(items: Vec<String>) -> ModelRc<SharedString> {
    model(items.into_iter().map(Into::into).collect())
}

#[cfg(feature = "live-test")]
pub fn preview(w: &AppWindow) {
    let rows = [
        ("www.google.com:443", 214, "7.3 KiB", 9),
        ("play.google.com:443", 215, "23.8 KiB", 313),
        ("speed.cloudflare.com:443", 215, "15.4 KiB", 292),
        ("speed.cloudflare.com:443", 215, "11.4 KiB", 292),
        ("x.com:443", 218, "1.5 KiB", 353),
        ("optimizationguide-pa.googleapis.com", 231, "138.0 KiB", 280),
        ("content-autofill.googleapis.com", 232, "8.0 KiB", 268),
        ("challenges.cloudflare.com", 233, "5.1 KiB", 86),
        ("www.google.com:443", 246, "7.3 KiB", 9),
        ("www.google.com:443", 249, "7.2 KiB", 10),
        ("api.x.com:443", 262, "105.6 KiB", 329),
        ("challenges.cloudflare.com", 269, "1.9 MiB", 305),
        ("www.google.com:443", 289, "7.2 KiB", 9),
        ("video.twimg.com:443", 305, "46.0 MiB", 284),
    ];
    let draft: Vec<ConnectionRow> = rows
        .into_iter()
        .enumerate()
        .map(|(i, (host, ms, total, age))| {
            let (down, up, heat) = match i {
                4 => ("873 B", "6.6 KiB", 1),
                13 => ("764.1 KiB", "232 B", 3),
                _ => ("0 B", "0 B", 0),
            };
            ConnectionRow {
                uid: i.to_string().into(),
                destination: host.into(),
                process: "chrome.exe".into(),
                route: "proxy".into(),
                delay: format!("{ms} ms").into(),
                down: down.into(),
                up: up.into(),
                total: total.into(),
                duration: format!("{age}s").into(),
                heat,
                closed: false,
            }
        })
        .collect();
    w.set_has_flows(true);
    w.set_flow_id(draft.last().unwrap().uid.clone());
    w.set_flow_rows(model(draft));
    w.set_flow_index(rows.len() as i32 - 1);
    let cards = [
        (
            "下行速率",
            "6.29 Mbps",
            0.79,
            [1.1, 2.3, 1.4, 4.6, 3.1, 3.9, 6.5, 2.7, 4.4, 3.2, 6.29],
        ),
        (
            "上行速率",
            "0.07 Mbps",
            0.35,
            [
                0.02, 0.05, 0.03, 0.04, 0.12, 0.02, 0.06, 0.03, 0.09, 0.05, 0.07,
            ],
        ),
        (
            "TCP 建连",
            "24 ms",
            0.24,
            [20., 19., 24., 27., 23., 20., 22., 32., 21., 20., 24.],
        ),
        (
            "活跃链路",
            "3",
            0.75,
            [1., 1., 2., 2., 3., 3., 3., 2., 3., 3., 3.],
        ),
        (
            "链路质量",
            "100.0 %",
            1.0,
            [
                99.8, 99.9, 100., 100., 99.5, 99.8, 100., 99.9, 99.9, 100., 100.,
            ],
        ),
    ];
    w.set_metrics(model(
        cards
            .into_iter()
            .enumerate()
            .map(|(i, (name, value, progress, samples))| {
                let mut curve = Vec::with_capacity(41);
                for pair in samples.windows(2) {
                    for j in 0..4 {
                        let t = j as f64 / 4.;
                        curve.push(pair[0] + (pair[1] - pair[0]) * t * t * (3. - 2. * t));
                    }
                }
                curve.push(samples[10]);
                Metric {
                    name: name.into(),
                    value: value.into(),
                    tint: Color::from_argb_encoded(0xff000000 | models::COLORS[i]),
                    plot: models::chart(&[(i, curve)], false),
                    progress,
                }
            })
            .collect(),
    ));
    w.set_sidebar(model(
        [
            ("会话", ""),
            ("当前节点", "Example LAX"),
            ("连接模式", "本地代理"),
            ("运行权限", "普通用户"),
            ("内核 PID", "53900"),
            ("网络配置", ""),
            ("物理出口", "以太网 10"),
            ("物理网关", "192.0.2.1"),
            ("HTTP 代理", "127.0.0.1:2090"),
            ("SOCKS 代理", "127.0.0.1:1080"),
            ("传输路径", ""),
            ("传输协议", "—"),
            ("实际路径", "relay"),
            ("TCP 协议栈", "lwip"),
            ("复用模式", "flow"),
            ("复用链路", "3"),
            ("调度策略", "competition"),
        ]
        .into_iter()
        .map(|(k, v)| TunnelField {
            label: k.into(),
            value: v.into(),
            heading: v.is_empty(),
        })
        .collect(),
    ));
    if std::env::args().any(|s| s == "--preview-overflow") {
        use slint::Model;
        w.set_flow_id("".into());
        w.set_flow_index(-1);
        let mut fields: Vec<_> = w.get_sidebar().iter().collect();
        for (label, value) in [
            ("P2P", "relay"), ("P2P 限制", "NAT"), ("多路径", "active"),
            ("链路质量", ""), ("成功 / 错误", "520 / 1"), ("活跃链路", "3"),
            ("xTCP 队列", "0 B"), ("丢弃 / 提交", "0 / 120"),
        ] {
            fields.push(TunnelField { label: label.into(), value: value.into(), heading: value.is_empty() });
        }
        w.set_sidebar(model(fields));
    }
    w.set_connected(true);
    w.set_status("已连接".into());
    w.set_primary("断开连接".into());
    w.set_kernel_version("2.1.7.0".into());
    w.set_footer(
        "已连接  00:06:51  |  ↓ 118.13 MiB   ↑ 47.06 MiB   活跃进程 1   链路错误 0".into(),
    );
}
#[derive(Default)]
pub struct View {
    pub kernel_version: Option<String>,
    pub probe: crate::probe::Probe,
    pub table: crate::connections::Table,
    pub policy_draft: String,
    flows: openppp2_client_core::flows::FlowTable,
    pub node: String,
    pub source: String,
    pub editor: String,
    pub sort: bool,
    pub rows: Vec<(String, String, Value)>,
    pub page: i32,
}
impl View {
    pub fn render(&mut self, w: &AppWindow, b: &mut BootstrapPayload, d: &mut bridge::Data) {
        let page = w.get_page();
        if self.page != page {
            w.set_selected("".into());
            self.page = page;
        }
        let en = b.settings["language"] == "English";
        w.set_english(en);
        w.set_policy_enabled(b.policy_enabled);
        let prefs = preferences(&b.settings);
        w.set_appearance(prefs.theme.clone());
        w.set_prefs(prefs);
        let c = &b.connection;
        let status = crate::i18n::status(&c.status, en);
        w.set_status(status.into());
        w.set_connected(c.status == "connected");
        w.set_zoomed(w.window().is_maximized());
        w.set_primary(
            (if c.recovery_pending {
                "Retry"
            } else if c.pid.is_some() {
                if en {
                    "Disconnect"
                } else {
                    "断开连接"
                }
            } else if en {
                "Connect"
            } else {
                "连接"
            })
            .into(),
        );
        let mut rows = vec![];
        let mut name = String::new();
        if let Some(sub) = b.subscription.as_mut() {
            if self.node.is_empty() && self.editor != "node" {
                self.node = b.current_node_id.clone().unwrap_or_default();
            }
            if self.node.is_empty() && self.editor != "node" {
                if let Some(n) = sub.nodes.first() {
                    self.node = n.id.clone();
                }
            }
            if page == 1 {
                sub.nodes.sort_by_key(|n| {
                    (
                        !n.favorite,
                        if self.sort {
                            d.latency.get(&n.id).copied().flatten().unwrap_or(u32::MAX)
                        } else {
                            0
                        },
                    )
                });
            }
            for n in &sub.nodes {
                if n.id == self.node {
                    name = n.name.clone();
                }
                if page == 1
                    && matches_node_filter(
                        w.get_node_filter(),
                        Some(n.source == NodeSource::Manual),
                    )
                {
                    let delay = d
                        .latency
                        .get(&n.id)
                        .copied()
                        .flatten()
                        .map(|v| format!("{v} ms"))
                        .unwrap_or_else(|| "—".into());
                    let v = if n.source == NodeSource::Manual {
                        json!({"name":n.name,"id":n.id,"subtitle":n.subtitle,"config":n.config,"options":n.options.clone().unwrap_or(json!({}))})
                    } else {
                        Value::Null
                    };
                    rows.push((
                        format!(
                            "{}  {}    {}    {}",
                            if n.favorite { "★" } else { "☆" },
                            n.name,
                            n.source_name,
                            delay
                        ),
                        n.id.clone(),
                        v,
                    ));
                }
            }
            if page == 1 && matches_node_filter(w.get_node_filter(), None) {
                for src in &sub.sources {
                    rows.push((
                        format!(
                            "RSS   {}    {}",
                            src.name,
                            if src.enabled { "ON" } else { "OFF" }
                        ),
                        "source".into(),
                        json!(src),
                    ))
                }
            }
        }
        if page == 2 {
            for k in ["direct-all", "proxy-all"] {
                rows.push((k.into(), k.into(), Value::Null))
            }
        }
        if page == 4 {
            for log in d.filtered_logs(w.get_filter().as_str(), w.get_query().as_str()) {
                rows.push((log, String::new(), Value::Null))
            }
        }
        if page == 0 || page == 3 {
            if let Some(pid) = c.pid {
                let ports: Vec<_> = ["httpProxy", "socksProxy"]
                    .iter()
                    .filter_map(|k| {
                        b.network[*k]
                            .as_str()?
                            .parse::<std::net::SocketAddr>()
                            .ok()
                            .map(|s| s.port())
                    })
                    .collect();

                for (name, remote, seconds) in self.flows.sample(pid, &ports) {
                    if page == 0 {
                        rows.push((
                            format!("{name}      {remote}      TCP      {seconds}s"),
                            String::new(),
                            Value::Null,
                        ));
                    }
                }
            } else {
                self.flows = Default::default();
            }
            let live = c.pid.is_some() && c.session_id == d.session;
            let flows = d
                .history
                .back()
                .map(|s| s.connections.as_slice())
                .unwrap_or_default();
            self.table.ingest(c.session_id, flows, &self.flows, live);
            if page == 0 {
                self.table.render(w);
            }
            let mut series = crate::traffic::series(&d.history, live);
            let tcp = crate::traffic::tcp_fallback(&mut series, self.probe.latency());
            let labels = if en {
                ["Download", "Upload", if tcp {"TCP connect"} else {"RTT"}, "Links", "Quality"]
            } else {
                ["下行速率", "上行速率", if tcp {"TCP 建连"} else {"延迟"}, "活跃链路", "链路质量"]
            };
            let mut metrics = vec![];
            for (i, values) in series.iter().enumerate() {
                let value = values
                    .last()
                    .map(|v| match i {
                        0 | 1 => format!("{v:.2} Mbps"),
                        2 => format!("{v:.0} ms"),
                        3 => format!("{v:.0}"),
                        _ => format!("{v:.1} %"),
                    })
                    .unwrap_or_else(|| "—".into());
                metrics.push(Metric {
                    name: labels[i].into(),
                    progress: (values.last().copied().unwrap_or(0.) / 100.).clamp(0.,1.) as f32,
                    value: value.into(),
                    tint: Color::from_argb_encoded(0xff000000 | models::COLORS[i]),
                    plot: models::chart(
                        &[(i, values[values.len().saturating_sub(40)..].to_vec())],
                        false,
                    ),
                });
            }
            w.set_metrics(model(metrics));
            if page == 3 {
                w.set_traffic(models::chart(
                    &[(0, series[0].clone()), (1, series[1].clone())],
                    true,
                ))
            }
            if page == 3 {
                crate::traffic::render(w, d.history.back().filter(|_| live), &self.table, en);
            } else {
                crate::sidebar::render(w, b, &name, en);
            }
            if let Some(s) = d.history.back().filter(|_| live && page == 0) {
                if let Some(m) = &s.multipath {
                    for p in &m.paths {
                        rows.push((crate::traffic::path_label(p), String::new(), Value::Null));
                    }
                }
                for p in &s.peers {
                    rows.push((
                        format!("{}    {}    {}", p.virtual_ip, p.state, p.effective_path),
                        String::new(),
                        Value::Null,
                    ))
                }
            }
        }
        if let Some(msg) = d.error.take() {
            w.set_notice(msg.into())
        }
        let total = d
            .history
            .back()
            .filter(|_| c.session_id == d.session && c.pid.is_some())
            .map(|s| {
                format!(
                    "↓ {:.2} MiB     ↑ {:.2} MiB     {} {}     {} {}",
                    s.rx_bytes as f64 / 1048576.,
                    s.tx_bytes as f64 / 1048576.,
                    if en { "Processes" } else { "活跃进程" },
                    self.table
                        .retained()
                        .filter(|(f, n)| !f.closed && !n.is_empty())
                        .map(|(_, n)| n)
                        .collect::<std::collections::BTreeSet<_>>()
                        .len(),
                    if en { "Link errors" } else { "链路错误" },
                    s.error_count
                )
            })
            .unwrap_or_default();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        w.set_kernel_version(self.kernel_version.as_deref().unwrap_or("—").into());
        w.set_footer(
            format!(
                "{}   {}     |     {}",
                status,
                crate::traffic::elapsed(c.connected_at, now),
                total
            )
            .into(),
        );
        let q = w.get_query().to_lowercase();
        rows.retain(|r| r.0.to_lowercase().contains(&q));
        w.set_rows(strings(rows.iter().map(|r| r.0.clone()).collect()));
        self.rows = rows;
    }
    pub fn select(&mut self, w: &AppWindow, i: i32) -> Option<String> {
        let (text, key, v) = self.rows.get(i as usize)?;
        w.set_selected(text.clone().into());
        w.set_notice("".into());
        self.editor = match w.get_page() {
            1 if key == "source" => {
                self.source = v["id"].as_str()?.into();
                "source".into()
            }
            1 => {
                self.node = key.clone();
                self.source.clear();
                if v.is_null() {
                    w.set_draft("".into());
                    w.set_edit_kind("".into());
                    self.editor.clear();
                    return None;
                }
                "node".into()
            }
            2 => return Some(key.clone()),
            5 => key.clone(),
            _ => return None,
        };
        w.set_draft(serde_json::to_string_pretty(v).unwrap().into());
        load_form(w, &self.editor, v);
        None
    }
}

pub fn load_form(w: &AppWindow, kind: &str, v: &Value) {
    w.set_edit_kind(kind.into());
    w.set_node_options(crate::node_options::load(v));
    w.set_edit_name(v["name"].as_str().unwrap_or_default().into());
    w.set_edit_subtitle(v["subtitle"].as_str().unwrap_or_default().into());
    w.set_source_enabled(v["enabled"].as_bool().unwrap_or(true));
    let addr = if kind == "source" {
        &v["url"]
    } else {
        &v["config"]["client"]["server"]
    };
    w.set_edit_address(addr.as_str().unwrap_or_default().into());
    w.set_advanced(false);
}

pub fn merge_fields(
    v: &mut Value,
    kind: &str,
    name: &str,
    address: &str,
    subtitle: &str,
    enabled: bool,
) -> Result<(), String> {
    if !v.is_object() {
        return Err("Invalid document".into());
    }
    match kind {
        "source" => {
            v["url"] = json!(address.trim());
            v["enabled"] = json!(enabled);
        }
        "node" => {
            if !v["config"]["client"].is_object() {
                return Err("Missing config.client".into());
            }
            v["config"]["client"]["server"] = json!(address.trim());
            v["subtitle"] = json!(subtitle);
        }
        _ => return Err("No editable record".into()),
    }
    v["name"] = json!(name.trim());
    Ok(())
}

#[test]
fn form_retains_advanced_fields() {
    let mut node = json!({"id":"local","options":{"mux":2},"config":{"client":{"server":"tcp://example.org:1","other":3}}});
    merge_fields(
        &mut node,
        "node",
        " edited ",
        "wss://example.org",
        "test",
        false,
    )
    .unwrap();
    assert_eq!(node["id"], "local");
    assert_eq!(node["options"]["mux"], 2);
    assert_eq!(node["config"]["client"]["other"], 3);
    assert_eq!(node["name"], "edited");
    let mut source = json!({"id":"s1","lastSyncedAt":123});
    merge_fields(
        &mut source,
        "source",
        "source",
        "https://example.org",
        "",
        false,
    )
    .unwrap();
    assert_eq!(source["lastSyncedAt"], 123);
    assert_eq!(source["enabled"], false);
    assert!(merge_fields(&mut source, "node", "", "", "", false).is_err());
}

fn matches_node_filter(filter: i32, manual: Option<bool>) -> bool {
    matches!(
        (filter, manual),
        (0, _) | (1, Some(true)) | (2, Some(false)) | (3, None)
    )
}

#[test]
fn source_filters_partition_the_combined_list() {
    for (index, kind) in [Some(true), Some(false), None].into_iter().enumerate() {
        for filter in 0..=3 {
            assert_eq!(
                matches_node_filter(filter, kind),
                filter == 0 || filter == index as i32 + 1
            );
        }
    }
}

fn preferences(settings: &Value) -> PreferencesView {
    PreferencesView {
        english: settings["language"] == "English",
        theme: match settings["appearance"].as_str() {
            Some("light" | "浅色") => "light",
            Some("dark" | "深色") => "dark",
            _ => "system",
        }
        .into(),
        proxy: settings["connectionMode"] == "proxy",
        tray: settings["closeToTray"] == true,
        autostart: settings["autostart"] == true,
        auto_proxy: settings["autoSystemProxy"] == true,
        kernel: settings["pppPath"].as_str().unwrap_or_default().into(),
    }
}
#[test]
fn maps_legacy_appearance_and_network_mode() {
    let p = preferences(&json!({"appearance":"浅色","connectionMode":"proxy","closeToTray":true}));
    assert_eq!(p.theme.as_str(), "light");
    assert!(p.tray && p.proxy && !p.auto_proxy);
    assert_eq!(preferences(&json!({})).theme.as_str(), "system");
}
