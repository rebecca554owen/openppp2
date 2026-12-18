use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StatsError {
    #[error("stats JSON 无效: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("stats type 必须是 ppp-stats")]
    WrongType,
    #[error("仅支持 stats version=1")]
    WrongVersion,
}

#[derive(Clone, Debug, Deserialize)]
struct ConnectionRecord {
    id: u64,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    policy: String,
    #[serde(default)]
    proxy_type: String,
    #[serde(default)]
    local_port: u16,
    #[serde(default)]
    rx_bytes: u64,
    #[serde(default)]
    tx_bytes: u64,
    #[serde(default)]
    started_ms: u64,
    #[serde(default)]
    connect_ms: u32,
    #[serde(default)]
    closed: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionView {
    pub id: String,
    pub process: String,
    pub target: String,
    pub protocol: String,
    pub policy: String,
    pub proxy_type: String,
    pub rtt_ms: Option<u32>,
    pub down_bps: f64,
    pub up_bps: f64,
    pub total_bytes: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub started_at: u64,
    pub status: String,
}


#[derive(Clone, Debug, Deserialize)]
struct StatsRecord {
    #[serde(default)]
    connections: Vec<Flow>,
    #[serde(default)]
    tauri_connections: Option<Vec<ConnectionRecord>>,
    #[serde(rename = "type")]
    record_type: String,
    version: u32,
    monotonic_ms: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    link: LinkRecord,
    runtime: RuntimeRecord,
    #[serde(default)]
    tcp_stack: Option<TcpStackRecord>,
    xtcp: Option<XtcpView>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Flow {
    pub id: u64,
    pub client_port: u16,
    pub listener_port: u16,
    pub host: String,
    pub port: u16,
    pub route: String,
    pub connect_ms: u64,
    pub closed: bool,
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    #[serde(skip_deserializing)]
    pub rx_bps: Option<u64>,
    #[serde(skip_deserializing)]
    pub tx_bps: Option<u64>,
}

fn byte_rate(current: Option<u64>, previous: Option<u64>, ms: u64) -> Option<u64> {
    current?
        .checked_sub(previous?)?
        .checked_mul(1000)?
        .checked_div(ms)
}

#[derive(Clone, Debug, Deserialize)]
struct TcpStackRecord {
    #[serde(default)]
    requested: String,
    #[serde(default)]
    active: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all(serialize = "camelCase"))]
pub struct XtcpView {
    pub flows_active: u64,
    pub ingress_submitted: u64,
    pub ingress_dropped: u64,
    pub queued_bytes: u64,
    pub worker_count: u32,
    pub shard_count: u32,
}

#[derive(Clone, Debug, Deserialize)]
struct LinkRecord {
    quality_percent: f64,
    grade: String,
    error_count: u64,
    success_count: u64,
}

#[derive(Clone, Debug, Deserialize)]
struct RuntimeRecord {
    phase: String,
    role: String,
    connected_monotonic_ms: Option<u64>,
    #[serde(default)]
    transport: String,
    #[serde(default)]
    mux_scheduler: String,
    #[serde(default)]
    mux_receiver_ordering: String,
    #[serde(default)]
    mux_pool_policy: String,
    #[serde(default)]
    mux_fallback_reason: String,
    mux_turbo: Option<bool>,
    #[serde(default)]
    p2p_priority: String,
    #[serde(default)]
    p2p_gate_reason: String,
    #[serde(default)]
    traffic: Option<TrafficRecord>,
    #[serde(default)]
    requested_mux_mode: String,
    #[serde(default)]
    effective_mux_mode: String,
    #[serde(default)]
    mux_active_links: u16,
    #[serde(default)]
    effective_path: String,
    #[serde(default)]
    p2p_state: String,
    #[serde(default)]
    peers: Vec<PeerRecord>,
    #[serde(default)]
    last_error: RuntimeError,
    #[serde(default)]
    multipath: Option<MultipathView>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultipathView {
    pub enabled: bool,
    pub policy: String,
    pub state: String,
    #[serde(alias = "active_paths")]
    pub active_paths: u32,
    #[serde(alias = "remaining_grace_ms")]
    pub remaining_grace_ms: Option<u64>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    pub paths: Vec<MultipathPathView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<CarrierView>,
    #[serde(alias = "reorder_events", skip_serializing_if = "Option::is_none")]
    pub reorder_events: Option<u64>,
    #[serde(
        alias = "reorder_buffered_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub reorder_buffered_bytes: Option<u64>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all(serialize = "camelCase"))]
pub struct CarrierView {
    pub path_id: String,
    pub link_id: u16,
    pub metrics_known: bool,
    pub app_limited: bool,
    pub rtt_ms: u64,
    pub jitter_ms: u64,
    pub queue_delay_ms: u64,
    pub retransmit_events: u64,
    pub retransmit_bytes: u64,
    pub delivery_rate_bytes_per_second: u64,
    pub capacity_rate_bytes_per_second: u64,
    pub queued_bytes: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultipathPathView {
    pub id: String,
    pub state: String,
    pub carriers: u32,
    #[serde(alias = "reconnect_attempts")]
    pub reconnect_attempts: u32,
    #[serde(alias = "error_code")]
    pub error_code: String,
    #[serde(alias = "rtt_ms", skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    #[serde(alias = "rx_bytes", skip_serializing_if = "Option::is_none")]
    pub rx_bytes: Option<u64>,
    #[serde(alias = "tx_bytes", skip_serializing_if = "Option::is_none")]
    pub tx_bytes: Option<u64>,
    #[serde(alias = "inflight_bytes", skip_serializing_if = "Option::is_none")]
    pub inflight_bytes: Option<u64>,
    #[serde(alias = "retransmit_bytes", skip_serializing_if = "Option::is_none")]
    pub retransmit_bytes: Option<u64>,
    #[serde(
        alias = "capacity_rate_bytes_per_second",
        skip_serializing_if = "Option::is_none"
    )]
    pub capacity_rate_bytes_per_second: Option<u64>,
    #[serde(alias = "queue_delay_ms", skip_serializing_if = "Option::is_none")]
    pub queue_delay_ms: Option<u64>,
    #[serde(alias = "bdp_bytes", skip_serializing_if = "Option::is_none")]
    pub bdp_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<u64>,
    #[serde(
        alias = "rx_unique_payload_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub rx_unique_payload_bytes: Option<u64>,
    #[serde(
        alias = "tx_unique_payload_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub tx_unique_payload_bytes: Option<u64>,
    #[serde(alias = "at_capacity", skip_serializing_if = "Option::is_none")]
    pub at_capacity: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
struct PeerRecord {
    #[serde(default)]
    virtual_ip: u32,
    #[serde(default)]
    state: String,
    #[serde(default)]
    effective_path: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerView {
    pub virtual_ip: String,
    pub state: String,
    pub effective_path: String,
}

impl From<&PeerRecord> for PeerView {
    fn from(peer: &PeerRecord) -> Self {
        // The kernel keeps the address in network byte order: first octet in the low byte.
        let ip = std::net::Ipv4Addr::from(peer.virtual_ip.to_le_bytes());
        Self {
            virtual_ip: ip.to_string(),
            state: peer.state.clone(),
            effective_path: peer.effective_path.clone(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
struct TrafficRecord {
    rx_bytes: u64,
    tx_bytes: u64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeError {
    pub code: u32,
    pub severity: String,
    pub retryable: bool,
    #[serde(alias = "user_message_key")]
    pub user_message_key: String,
    #[serde(alias = "diagnostic_detail")]
    pub diagnostic_detail: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatsView {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub connections: Vec<Flow>,
    pub has_flow_telemetry: bool,
    pub tauri_connections: Vec<ConnectionView>,
    pub sampled_at: u64,
    pub rx_rate_mbps: f64,
    pub tx_rate_mbps: f64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub quality_percent: f64,
    pub quality_grade: String,
    pub error_count: u64,
    pub success_count: u64,
    pub phase: String,
    pub role: String,
    pub connected_ms: Option<u64>,
    pub transport: String,
    pub mux_scheduler: String,
    pub mux_receiver_ordering: String,
    pub mux_pool_policy: String,
    pub mux_fallback_reason: String,
    pub mux_turbo: Option<bool>,
    pub p2p_priority: String,
    pub p2p_gate_reason: String,
    pub requested_tcp_stack: String,
    pub xtcp: Option<XtcpView>,
    pub requested_mux_mode: String,
    pub effective_mux_mode: String,
    pub active_links: u16,
    pub mux_active_links: u16,
    pub effective_path: String,
    pub p2p_state: String,
    pub peers: Vec<PeerView>,
    pub tcp_stack: String,
    pub last_error: RuntimeError,
    pub multipath: Option<MultipathView>,
}

#[derive(Default)]
pub struct StatsSampler {
    previous: Option<StatsRecord>,
    current: Option<StatsView>,
    previous_connections: HashMap<u64, (u64, u64, u64)>,
    process_cache: HashMap<u64, String>,
}

impl StatsSampler {
    pub fn current(&self) -> Option<&StatsView> {
        self.current.as_ref()
    }

    pub fn consume_line(&mut self, line: &str) -> Result<StatsView, StatsError> {
        let mut record: StatsRecord = serde_json::from_str(line)?;
        if record.record_type != "ppp-stats" {
            return Err(StatsError::WrongType);
        }
        if record.version != 1 {
            return Err(StatsError::WrongVersion);
        }
        // Session traffic includes proxy traffic; legacy top-level counters may only cover TUN.
        if let Some(traffic) = &record.runtime.traffic {
            record.rx_bytes = traffic.rx_bytes;
            record.tx_bytes = traffic.tx_bytes;
        }
        let (rx_rate_mbps, tx_rate_mbps) = self
            .previous
            .as_ref()
            .and_then(|previous| {
                let elapsed = record.monotonic_ms.checked_sub(previous.monotonic_ms)?;
                let rx = record.rx_bytes.checked_sub(previous.rx_bytes)?;
                let tx = record.tx_bytes.checked_sub(previous.tx_bytes)?;
                (elapsed > 0).then(|| {
                    (
                        rx as f64 * 8.0 / elapsed as f64 / 1000.0,
                        tx as f64 * 8.0 / elapsed as f64 / 1000.0,
                    )
                })
            })
            .unwrap_or((0.0, 0.0));
        record.connections.truncate(128);
        if let Some(prev) = &self.previous {
            let ms = record.monotonic_ms.saturating_sub(prev.monotonic_ms);
            for flow in &mut record.connections {
                if let Some(old) = prev
                    .connections
                    .iter()
                    .find(|f| f.id == flow.id && !f.closed)
                {
                    flow.rx_bps = byte_rate(flow.rx_bytes, old.rx_bytes, ms);
                    flow.tx_bps = byte_rate(flow.tx_bytes, old.tx_bytes, ms);
                }
            }
        }
        let sampled_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let has_flow_telemetry = record.tauri_connections.is_some();
        let tauri_connections = if let Some(raw_connections) = &record.tauri_connections {
            let need_lookup = raw_connections
                .iter()
                .any(|item| !item.closed && item.local_port > 0 && !self.process_cache.contains_key(&item.id));
            let port_processes = if need_lookup {
                crate::windows::lookup_tcp_processes()
            } else {
                HashMap::new()
            };
            let mut next_prev = HashMap::with_capacity(raw_connections.len());
            let mut next_cache = HashMap::with_capacity(raw_connections.len());
            let mut views = Vec::with_capacity(raw_connections.len());
            for item in raw_connections.iter().take(128) {
                let process = self
                    .process_cache
                    .get(&item.id)
                    .cloned()
                    .or_else(|| {
                        if item.local_port > 0 {
                            port_processes.get(&item.local_port).cloned()
                        } else {
                            None
                        }
                    })
                    .unwrap_or_else(|| {
                        if !item.proxy_type.is_empty() {
                            format!("{}-client", item.proxy_type)
                        } else {
                            "unknown".to_owned()
                        }
                    });
                if !process.ends_with("-client") && process != "unknown" {
                    next_cache.insert(item.id, process.clone());
                }
                let (down_bps, up_bps) = if item.closed {
                    (0.0, 0.0)
                } else {
                    self.previous_connections
                        .get(&item.id)
                        .and_then(|&(prev_ms, prev_rx, prev_tx)| {
                            let elapsed = record.monotonic_ms.checked_sub(prev_ms)?;
                            if elapsed == 0 {
                                return None;
                            }
                            let drx = item.rx_bytes.saturating_sub(prev_rx);
                            let dtx = item.tx_bytes.saturating_sub(prev_tx);
                            Some((
                                drx as f64 * 1000.0 / elapsed as f64,
                                dtx as f64 * 1000.0 / elapsed as f64,
                            ))
                        })
                        .unwrap_or((0.0, 0.0))
                };
                next_prev.insert(item.id, (record.monotonic_ms, item.rx_bytes, item.tx_bytes));
                let age_ms = record.monotonic_ms.saturating_sub(item.started_ms);
                views.push(ConnectionView {
                    id: format!("flow-{}", item.id),
                    process,
                    target: item.target.clone(),
                    protocol: if item.protocol.is_empty() {
                        "TCP".to_owned()
                    } else {
                        item.protocol.clone()
                    },
                    policy: if item.policy.is_empty() {
                        "Proxy".to_owned()
                    } else {
                        item.policy.clone()
                    },
                    proxy_type: item.proxy_type.clone(),
                    rtt_ms: (item.connect_ms > 0).then_some(item.connect_ms),
                    down_bps,
                    up_bps,
                    total_bytes: item.rx_bytes.saturating_add(item.tx_bytes),
                    rx_bytes: item.rx_bytes,
                    tx_bytes: item.tx_bytes,
                    started_at: sampled_at.saturating_sub(age_ms),
                    status: if item.closed {
                        "closed".to_owned()
                    } else {
                        "active".to_owned()
                    },
                });
            }
            self.previous_connections = next_prev;
            self.process_cache = next_cache;
            views
        } else {
            self.previous_connections.clear();
            self.process_cache.clear();
            Vec::new()
        };
        let view = StatsView {
            connections: record.connections.clone(),
            sampled_at,
            has_flow_telemetry,
            tauri_connections,
            rx_rate_mbps,
            tx_rate_mbps,
            rx_bytes: record.rx_bytes,
            tx_bytes: record.tx_bytes,
            quality_percent: record.link.quality_percent,
            quality_grade: record.link.grade.clone(),
            error_count: record.link.error_count,
            success_count: record.link.success_count,
            phase: record.runtime.phase.clone(),
            role: record.runtime.role.clone(),
            connected_ms: record
                .runtime
                .connected_monotonic_ms
                .filter(|start| *start != 0 && record.runtime.phase == "connected")
                .and_then(|start| record.monotonic_ms.checked_sub(start)),
            transport: record.runtime.transport.clone(),
            mux_scheduler: record.runtime.mux_scheduler.clone(),
            mux_receiver_ordering: record.runtime.mux_receiver_ordering.clone(),
            mux_pool_policy: record.runtime.mux_pool_policy.clone(),
            mux_fallback_reason: record.runtime.mux_fallback_reason.clone(),
            mux_turbo: record.runtime.mux_turbo,
            p2p_priority: record.runtime.p2p_priority.clone(),
            p2p_gate_reason: record.runtime.p2p_gate_reason.clone(),
            requested_tcp_stack: record
                .tcp_stack
                .as_ref()
                .map(|stack| stack.requested.clone())
                .unwrap_or_default(),
            xtcp: record.xtcp.clone(),
            requested_mux_mode: record.runtime.requested_mux_mode.clone(),
            effective_mux_mode: record.runtime.effective_mux_mode.clone(),
            active_links: if record.runtime.phase == "connected" {
                record.runtime.mux_active_links.max(1)
            } else {
                0
            },
            mux_active_links: record.runtime.mux_active_links,
            effective_path: record.runtime.effective_path.clone(),
            p2p_state: record.runtime.p2p_state.clone(),
            peers: record.runtime.peers.iter().map(PeerView::from).collect(),
            tcp_stack: record
                .tcp_stack
                .as_ref()
                .map(|stack| stack.active.clone())
                .unwrap_or_default(),
            last_error: record.runtime.last_error.clone(),
            multipath: record.runtime.multipath.clone(),
        };
        self.previous = Some(record);
        self.current = Some(view.clone());
        Ok(view)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> serde_json::Value {
        json!({
            "type":"ppp-stats","version":1,"monotonic_ms":2500,"rx_bytes":5,"tx_bytes":8,
            "link":{"quality_percent":99.5,"grade":"Good","error_count":1,"success_count":199},
            "runtime":{"phase":"connected","role":"client"}
        })
    }

    #[test]
    fn kernel_telemetry_survives_deserialization_and_ipc() {
        let mut row = sample();
        row["tcp_stack"] = json!({"requested":"auto","active":"xtcp"});
        row["xtcp"] = json!({"flows_active":22,"ingress_dropped":4,"ingress_submitted":500,"queued_bytes":31});
        row["runtime"]["connected_monotonic_ms"] = json!(400);
        row["runtime"]["transport"] = json!("wss");
        row["runtime"]["mux_turbo"] = json!(false);
        row["runtime"]["mux_scheduler"] = json!("adaptive");
        row["runtime"]["multipath"] = json!({
            "enabled":true,"state":"active","policy":"adaptive","active_paths":1,
            "reorder_events":12,"reorder_buffered_bytes":256,
            "paths":[{"id":"a","state":"joined","carriers":1,"reconnect_attempts":2,
                "error_code":"","rtt_ms":null,"capacity_rate_bytes_per_second":32000,
                "queue_delay_ms":3,"at_capacity":false,"tx_unique_payload_bytes":37}],
            "links":[{"path_id":"a","link_id":1,"metrics_known":true,"rtt_ms":35,
                "jitter_ms":5,"retransmit_events":7,"delivery_rate_bytes_per_second":30000}]
        });
        let view = StatsSampler::default()
            .consume_line(&row.to_string())
            .unwrap();
        assert_eq!(view.connected_ms, Some(2100));
        assert_eq!(view.transport, "wss");
        assert_eq!(view.mux_turbo, Some(false));
        assert_eq!(view.mux_scheduler, "adaptive");
        assert_eq!(view.requested_tcp_stack, "auto");
        assert_eq!(view.tcp_stack, "xtcp");
        assert_eq!(view.xtcp.as_ref().unwrap().flows_active, 22);
        let multi = view.multipath.as_ref().unwrap();
        assert_eq!(multi.paths[0].at_capacity, Some(false));
        assert_eq!(multi.paths[0].rtt_ms, None);
        assert_eq!(multi.links[0].rtt_ms, 35);
        assert!(multi.links[0].metrics_known);
        let ipc = serde_json::to_value(&view).unwrap();
        assert_eq!(ipc["xtcp"]["ingressDropped"], 4);
        assert_eq!(ipc["multipath"]["links"][0]["jitterMs"], 5);
        assert_eq!(
            ipc["multipath"]["paths"][0]["capacityRateBytesPerSecond"],
            32000
        );
        assert_eq!(ipc["multipath"]["reorderEvents"], 12);
    }

    #[test]
    fn native_and_tauri_flows_have_independent_wire_keys() {
        let mut sampler = StatsSampler::default();
        let mut row = sample();
        assert!(!sampler.consume_line(&row.to_string()).unwrap().has_flow_telemetry);
        row["connections"] = json!([{"id":7,"client_port":0,"listener_port":0,
            "host":"native.example","port":443,"route":"direct","connect_ms":9,"closed":false}]);
        row["tauri_connections"] = json!([{"id":7,"target":"tauri.example:443",
            "policy":"Proxy","rx_bytes":10,"tx_bytes":8,"started_ms":1000}]);
        let first = sampler.consume_line(&row.to_string()).unwrap();
        assert!(first.has_flow_telemetry);
        assert_eq!(first.connections[0].host, "native.example");
        assert!(first.connections[0].rx_bytes.is_none());
        let ipc = serde_json::to_value(first).unwrap();
        assert_eq!(ipc["tauriConnections"][0]["target"], "tauri.example:443");
        row["tauri_connections"] = json!([]);
        let empty = sampler.consume_line(&row.to_string()).unwrap();
        assert!(empty.has_flow_telemetry && empty.tauri_connections.is_empty());
        assert_eq!(empty.connections.len(), 1);
    }

    #[test]
    fn missing_invalid_or_inactive_start_times_do_not_imply_uptime() {
        let mut sampler = StatsSampler::default();
        let mut row = sample();
        let old = sampler.consume_line(&row.to_string()).unwrap();
        assert!(old.xtcp.is_none() && old.mux_turbo.is_none() && old.connected_ms.is_none());
        for (phase, start) in [("connected", 0), ("connected", 2501), ("reconnecting", 100)] {
            row["runtime"]["phase"] = json!(phase);
            row["runtime"]["connected_monotonic_ms"] = json!(start);
            assert_eq!(
                sampler.consume_line(&row.to_string()).unwrap().connected_ms,
                None
            );
        }
    }
}
