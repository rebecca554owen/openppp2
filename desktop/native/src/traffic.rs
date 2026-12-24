use crate::{AppWindow, TrafficBar, TrafficView};
use openppp2_client_core::stats::Flow;
use openppp2_client_core::stats::{MultipathPathView, StatsView};
use slint::{Color, ModelRc, VecModel};
use std::{
    collections::{BTreeMap, VecDeque},
    rc::Rc,
};

fn model<T: Clone + 'static>(rows: Vec<T>) -> ModelRc<T> {
    Rc::new(VecModel::from(rows)).into()
}

fn size(n: u64) -> String {
    let mut value = n as f64;
    for unit in ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        if value < 1024.0 {
            return if unit == "B" {
                format!("{n} B")
            } else {
                format!("{value:.2} {unit}")
            };
        }
        value /= 1024.0;
    }
    unreachable!()
}

pub(crate) fn breakdown<'a>(
    rows: impl Iterator<Item = (&'a Flow, &'a str)>,
    en: bool,
    query: &str,
) -> (Vec<TrafficBar>, Vec<TrafficBar>, String) {
    let mut processes = BTreeMap::<&str, u64>::new();
    let mut policies = BTreeMap::<&str, u32>::new();
    let mut measured = 0;
    let mut count = 0;
    for (flow, name) in rows {
        let name = match (name, en) {
            ("", true) => "Unknown",
            ("", false) => "未知进程",
            _ => name,
        };
        if !query.is_empty()
            && ![name, &flow.host, &flow.route]
                .iter()
                .any(|s| s.to_lowercase().contains(query))
        {
            continue;
        }
        count += 1;
        *policies.entry(&flow.route).or_default() += 1;
        if let (Some(rx), Some(tx)) = (flow.rx_bytes, flow.tx_bytes) {
            measured += 1;
            let sum = processes.entry(name).or_default();
            *sum = sum.saturating_add(rx).saturating_add(tx);
        }
    }
    let mut processes: Vec<_> = processes.into_iter().collect();
    processes.sort_by_key(|(_, bytes)| std::cmp::Reverse(*bytes));
    let peak = processes.first().map_or(1, |(_, bytes)| (*bytes).max(1));
    let ranked = processes
        .into_iter()
        .map(|(name, bytes)| TrafficBar {
            name: name.into(),
            amount: size(bytes).into(),
            fraction: bytes as f32 / peak as f32,
            tint: Color::from_argb_encoded(0xff38bdf8),
        })
        .collect();
    let routes = policies
        .into_iter()
        .map(|(route, n)| {
            let fraction = n as f32 / count as f32;
            let (name, color) = match route {
                "proxy" => (if en { "Proxy" } else { "代理" }, 0xff60a5fa),
                "direct" => (if en { "Direct" } else { "直连" }, 0xff34d399),
                "reject" => (if en { "Reject" } else { "拒绝" }, 0xfff87171),
                _ => (route, 0xffa78bfa),
            };
            TrafficBar {
                name: name.into(),
                amount: format!("{n}   {:.1}%", fraction * 100.).into(),
                fraction,
                tint: Color::from_argb_encoded(color),
            }
        })
        .collect();
    let coverage = if en {
        format!("{measured}/{count} metered")
    } else {
        format!("已计量 {measured}/{count}")
    };
    (ranked, routes, coverage)
}

fn details(s: &StatsView, en: bool) -> Vec<String> {
    let mut rows = vec![];
    let bytes = |v: Option<u64>| v.map(size).unwrap_or_else(|| "—".into());
    if let Some(m) = &s.multipath {
        let active = if en { "active" } else { "活跃" };
        let state = if m.enabled {
            m.state.as_str()
        } else if en {
            "Disabled"
        } else {
            "未启用"
        };
        rows.push(format!(
            "{state}    {}    {active} {}/{}",
            m.policy,
            m.active_paths,
            m.paths.len()
        ));
        if let Some(ms) = m.remaining_grace_ms {
            rows.push(format!(
                "{}  {ms} ms",
                if en {
                    "Grace remaining"
                } else {
                    "剩余宽限时间"
                }
            ));
        }
        if let Some(n) = m.reorder_events {
            rows.push(format!(
                "{}  {n}    {}",
                if en { "Reorders" } else { "重排序事件" },
                bytes(m.reorder_buffered_bytes)
            ));
        }
        for p in &m.paths {
            rows.push(path_label(p));
            rows.push(format!(
                "{} {}    {} {}    {} {}",
                if en { "In flight" } else { "在途" },
                bytes(p.inflight_bytes),
                if en { "Retransmitted" } else { "重传" },
                bytes(p.retransmit_bytes),
                if en { "Reconnects" } else { "重连" },
                p.reconnect_attempts
            ));
            if let Some(cap) = p.capacity_rate_bytes_per_second {
                rows.push(format!(
                    "{} {}/s    {} {}",
                    if en { "Capacity" } else { "容量" },
                    size(cap),
                    if en { "Queue delay" } else { "排队延迟" },
                    p.queue_delay_ms
                        .map(|ms| format!("{ms} ms"))
                        .unwrap_or_else(|| "—".into())
                ));
            }
            if !p.error_code.is_empty() {
                rows.push(format!(
                    "{}  {}",
                    if en { "Error" } else { "错误" },
                    p.error_code
                ));
            }
        }
        for link in &m.links {
            let id = format!("{} · #{}", link.path_id, link.link_id);
            if link.metrics_known {
                rows.push(format!(
                    "{id}    RTT {} ms    {} {} ms    {}/s",
                    link.rtt_ms,
                    if en { "Jitter" } else { "抖动" },
                    link.jitter_ms,
                    size(link.delivery_rate_bytes_per_second)
                ));
                rows.push(format!(
                    "{} {}    {} {}    ↓ {}    ↑ {}",
                    if en { "Queued" } else { "排队" },
                    size(link.queued_bytes),
                    if en { "Retransmits" } else { "重传次数" },
                    link.retransmit_events,
                    size(link.rx_bytes),
                    size(link.tx_bytes)
                ));
            } else {
                rows.push(format!("{id}    RTT —"));
            }
        }
    }
    for peer in &s.peers {
        rows.push(format!(
            "{}   {}   {}",
            peer.virtual_ip, peer.state, peer.effective_path
        ));
    }
    rows
}

pub fn render(
    w: &AppWindow,
    stats: Option<&StatsView>,
    table: &crate::connections::Table,
    en: bool,
) {
    let totals = stats
        .map(|s| {
            [
                format!("{:.2} Mbps", s.rx_rate_mbps),
                format!("{:.2} Mbps", s.tx_rate_mbps),
                size(s.rx_bytes),
                size(s.tx_bytes),
            ]
        })
        .unwrap_or_else(|| std::array::from_fn(|_| "—".into()));
    let (processes, routes, coverage) = breakdown(
        table.retained().filter(|_| stats.is_some()),
        en,
        &w.get_query().to_lowercase(),
    );
    let paths = stats.map(|s| details(s, en)).unwrap_or_default();
    w.set_traffic_view(TrafficView {
        totals: model(totals.into_iter().map(Into::into).collect()),
        processes: model(processes),
        routes: model(routes),
        coverage: coverage.into(),
        paths: model(paths.into_iter().map(Into::into).collect()),
    });
}

#[test]
fn unmetered_connections_contribute_to_policy_only() {
    let f:Flow=serde_json::from_value(serde_json::json!({"id":1,"host":"example.org","port":443,"client_port":55555,"listener_port":8080,"route":"proxy","connect_ms":10,"closed":false,"rx_bytes":8,"tx_bytes":3})).unwrap();
    let mut g = f.clone();
    g.rx_bytes = None;
    g.route = "direct".into();
    let rows = [(&f, "App"), (&f, "App"), (&g, "Other")];
    let (rank, policies, coverage) = breakdown(rows.into_iter(), true, "");
    assert_eq!(rank.len(), 1);
    assert_eq!(rank[0].amount.as_str(), "22 B");
    assert_eq!(policies.len(), 2);
    assert_eq!(coverage, "2/3 metered");
    assert!(breakdown(rows.into_iter(), true, "other").0.is_empty());
}

pub fn elapsed(start: Option<u64>, now: u64) -> String {
    let seconds = start
        .map(|s| now.saturating_sub(s) / 1000)
        .unwrap_or_default();
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

#[test]
fn uptime_handles_clock_changes_and_long_sessions() {
    assert_eq!(elapsed(None, 10000), "00:00:00");
    assert_eq!(elapsed(Some(12000), 10000), "00:00:00");
    assert_eq!(elapsed(Some(1000), 90124000), "25:02:03");
}

pub fn series(history: &VecDeque<StatsView>, live: bool) -> [Vec<f64>; 5] {
    let mut values: [Vec<f64>; 5] = Default::default();
    let Some(latest) = history.back().filter(|_| live) else {
        return values;
    };
    for sample in history.iter().filter(|s| {
        latest
            .sampled_at
            .checked_sub(s.sampled_at)
            .is_some_and(|ms| ms < 60_000)
    }) {
        values[0].push(sample.rx_rate_mbps);
        values[1].push(sample.tx_rate_mbps);
        // Never interpolate latency across a missing observation.
        match sample
            .multipath
            .as_ref()
            .and_then(|m| m.paths.iter().filter_map(|p| p.rtt_ms).min())
        {
            Some(ms) => values[2].push(ms as f64),
            None => values[2].clear(),
        }
        values[3].push(sample.active_links as f64);
        values[4].push(sample.quality_percent);
    }
    values
}
/// A TCP connect time is a single measurement, not a continuous RTT series.
pub fn tcp_fallback(series: &mut [Vec<f64>; 5], ms: Option<u32>) -> bool {
    if let Some(ms) = ms.filter(|_| series[2].is_empty()) {
        series[2].push(f64::from(ms));
        return true;
    }
    false
}

#[test]
fn measured_rtt_takes_precedence_over_tcp_probe() {
    let mut curves: [Vec<f64>; 5] = Default::default();
    assert!(!tcp_fallback(&mut curves, None));
    assert!(tcp_fallback(&mut curves, Some(0)));
    assert_eq!(curves[2], vec![0.]);
    curves[2] = vec![18., 22.];
    assert!(!tcp_fallback(&mut curves, Some(73)));
    assert_eq!(curves[2], vec![18., 22.]);
}

pub fn path_label(p: &MultipathPathView) -> String {
    let bytes = |v: Option<u64>| v.map(size).unwrap_or_else(|| "—".into());
    let latency = p
        .rtt_ms
        .map(|v| format!("{v} ms"))
        .unwrap_or_else(|| "—".into());
    format!(
        "{}    {}    RTT {}    ×{}    ↓ {}    ↑ {}",
        p.id,
        p.state,
        latency,
        p.carriers,
        bytes(p.rx_bytes),
        bytes(p.tx_bytes)
    )
}

#[test]
fn rate_window_and_missing_latency() {
    use openppp2_client_core::stats::StatsSampler;
    use serde_json::json;
    let mut sampler = StatsSampler::default();
    let mut samples = VecDeque::new();
    for t in [0u64, 59000, 60000] {
        let line = json!({"type":"ppp-stats","version":1,"monotonic_ms":t,"rx_bytes":t*1000,"tx_bytes":t*125,
            "link":{"quality_percent":98.0,"grade":"A","error_count":0,"success_count":1},
            "runtime":{"role":"client","phase":"connected","multipath":{"enabled":true,"policy":"auto","state":"up","active_paths":1,
            "paths":[{"id":"test","state":"up","carriers":1,"reconnect_attempts":0,"error_code":"","rtt_ms":(t!=60000).then_some(24)}]}}});
        let mut sample = sampler.consume_line(&line.to_string()).unwrap();
        sample.sampled_at = t;
        samples.push_back(sample);
        if t == 59000 {
            assert_eq!(series(&samples, true)[2], vec![24., 24.]);
        }
    }
    let result = series(&samples, true);
    assert_eq!(result[0], vec![8., 8.]);
    assert_eq!(result[1], vec![1., 1.]);
    assert!(result[2].is_empty());
    assert!(series(&samples, false).iter().all(Vec::is_empty));
    let path = &samples.back().unwrap().multipath.as_ref().unwrap().paths[0];
    assert!(path_label(path).contains("RTT —"));
}
