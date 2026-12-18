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
struct StatsRecord {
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
    #[serde(default)]
    connections: Option<Vec<ConnectionRecord>>,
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
struct TcpStackRecord {
    #[serde(default)]
    active: String,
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
    pub has_flow_telemetry: bool,
    pub connections: Vec<ConnectionView>,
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
        let sampled_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let has_flow_telemetry = record.connections.is_some();
        let connections = if let Some(raw_connections) = &record.connections {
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
            for item in raw_connections {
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
            sampled_at,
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
            requested_mux_mode: record.runtime.requested_mux_mode.clone(),
            effective_mux_mode: record.runtime.effective_mux_mode.clone(),
            active_links: if record.runtime.phase == "connected" { record.runtime.mux_active_links.max(1) } else { 0 },
            mux_active_links: record.runtime.mux_active_links,
            effective_path: record.runtime.effective_path.clone(),
            p2p_state: record.runtime.p2p_state.clone(),
            peers: record.runtime.peers.iter().map(PeerView::from).collect(),
            tcp_stack: record.tcp_stack.as_ref().map(|stack| stack.active.clone()).unwrap_or_default(),
            last_error: record.runtime.last_error.clone(),
            multipath: record.runtime.multipath.clone(),
            has_flow_telemetry,
            connections,
        };
        self.previous = Some(record);
        self.current = Some(view.clone());
        Ok(view)
    }
}
