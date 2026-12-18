use crate::{AppWindow, ConnectionRow};
use openppp2_client_core::{flows::FlowTable, stats::Flow};
use slint::{Model, VecModel};
use std::{collections::BTreeMap, rc::Rc};

#[derive(Default)]
pub struct Table {
    session: u64,
    rows: BTreeMap<u64, (Flow, String, u64)>,
    cleared: u64,
}
fn size(v: Option<u64>) -> String {
    match v {
        None => "—".into(),
        Some(n) if n >= 1048576 => format!("{:.1} MiB", n as f64 / 1048576.),
        Some(n) if n >= 1024 => format!("{:.1} KiB", n as f64 / 1024.),
        Some(n) => format!("{n} B"),
    }
}
fn total(f: &Flow) -> Option<u64> {
    Some(f.rx_bytes?.saturating_add(f.tx_bytes?))
}
impl Table {
    pub fn retained(&self) -> impl Iterator<Item = (&Flow, &str)> {
        self.rows
            .values()
            .map(|(flow, name, _)| (flow, name.as_str()))
    }
    #[cfg(test)]
    pub fn summary(&self, en: bool) -> Vec<String> {
        let mut processes = BTreeMap::new();
        let mut routes = BTreeMap::new();
        let mut out = Vec::new();
        for (flow, process, _) in self.rows.values() {
            *routes.entry(flow.route.as_str()).or_insert(0usize) += 1;
            if let Some(bytes) = total(flow) {
                let key = if process.is_empty() {
                    if en {
                        "Unknown"
                    } else {
                        "未知进程"
                    }
                } else {
                    process.as_str()
                };
                let sum = processes.entry(key).or_insert(0u64);
                *sum = sum.saturating_add(bytes);
            }
        }
        if self.rows.is_empty() {
            return out;
        }
        let label = if en { "Retained flows" } else { "保留连接" };
        out.push(format!("{label}   {}", self.rows.len()));
        for (route, count) in routes {
            out.push(format!(
                "{}    {:.1}%    ({})",
                route,
                count as f64 * 100. / self.rows.len() as f64,
                count
            ));
        }
        let mut ranks: Vec<_> = processes.into_iter().collect();
        ranks.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        let max = ranks.first().map(|(_, v)| *v).unwrap_or_default().max(1);
        for (name, v) in ranks {
            out.push(format!(
                "{}    {}    {}",
                name,
                size(Some(v)),
                "▰".repeat((v as f64 / max as f64 * 18.).round() as usize)
            ));
        }
        out
    }
    pub fn clear(&mut self) {
        self.rows.retain(|id, (f, _, _)| {
            if f.closed {
                self.cleared = self.cleared.max(*id);
            }
            !f.closed
        });
    }
    pub fn ingest(&mut self, session: u64, flows: &[Flow], table: &FlowTable, live: bool) {
        if session != self.session {
            *self = Self {
                session,
                ..Self::default()
            }
        }
        for (flow, _, _) in self.rows.values_mut() {
            flow.closed = true;
        }
        if !live {
            return;
        }
        for f in flows {
            if f.closed && f.id <= self.cleared && !self.rows.contains_key(&f.id) {
                continue;
            }
            let (name, age) = table
                .client(f.client_port, f.listener_port)
                .map(|(s, t)| (s.to_owned(), t))
                .or_else(|| self.rows.get(&f.id).map(|(_, s, t)| (s.clone(), *t)))
                .unwrap_or_default();
            self.rows.insert(f.id, (f.clone(), name, age));
        }
        while self.rows.len() > 256 {
            if let Some(id) = self.rows.iter().find(|(_, r)| r.0.closed).map(|(i, _)| *i) {
                self.rows.remove(&id);
            } else {
                break;
            }
        }
    }
    pub fn render(&self, w: &AppWindow) {
        let q = w.get_query().to_lowercase();
        let filter = w.get_flow_filter();
        let mut rows: Vec<_> = self
            .rows
            .values()
            .filter(|(f, n, _)| {
                (filter.is_empty() || filter.as_str() == f.route)
                    && (f.host.to_lowercase().contains(&q) || n.to_lowercase().contains(&q))
            })
            .collect();
        rows.sort_by(|(a, name, t), (b, other, u)| match w.get_flow_sort() {
            0 => a.host.cmp(&b.host),
            1 => a.route.cmp(&b.route),
            2 => a.connect_ms.cmp(&b.connect_ms),
            3 => a.rx_bps.cmp(&b.rx_bps),
            4 => a.tx_bps.cmp(&b.tx_bps),
            5 => total(a).cmp(&total(b)),
            7 => name.cmp(other),
            _ => t.cmp(u),
        });
        if w.get_flow_reverse() {
            rows.reverse()
        }
        let items: Vec<_> = rows
            .into_iter()
            .map(|(f, n, age)| {
                let rate = f
                    .rx_bps
                    .unwrap_or_default()
                    .saturating_add(f.tx_bps.unwrap_or_default());
                ConnectionRow {
                    uid: f.id.to_string().into(),
                    destination: format!("{}:{}", f.host, f.port).into(),
                    process: n.as_str().into(),
                    route: f.route.as_str().into(),
                    delay: format!("{} ms", f.connect_ms).into(),
                    down: size(f.rx_bps).into(),
                    up: size(f.tx_bps).into(),
                    total: size(total(f)).into(),
                    duration: format!("{age}s").into(),
                    closed: f.closed,
                    heat: match rate {
                        0 => 0,
                        1..=65535 => 1,
                        65536..=524287 => 2,
                        524288..=2097151 => 3,
                        _ => 4,
                    },
                }
            })
            .collect();
        w.set_has_flows(!self.rows.is_empty());
        let index = items.iter().position(|item| item.uid == w.get_flow_id());
        if index.is_none() {
            w.set_flow_id("".into());
        }
        w.set_flow_rows(Rc::new(VecModel::from(items)).into());
        w.set_flow_index(index.map(|i| i as i32).unwrap_or(-1));
    }
}
pub fn navigate(w: &AppWindow, down: bool) {
    let rows = w.get_flow_rows();
    if rows.row_count() == 0 {
        return;
    }
    let last = rows.row_count() as i32 - 1;
    let index = match (w.get_flow_index(), down) {
        (-1, false) => last,
        (i, true) => (i + 1).min(last),
        (i, false) => (i - 1).max(0),
    };
    if let Some(row) = rows.row_data(index as usize) {
        w.set_flow_id(row.uid);
        w.set_flow_index(index);
    }
}
pub fn copy(w: &AppWindow) {
    if let Some(row) = w.get_flow_rows().iter().find(|r| r.uid == w.get_flow_id()) {
        if let Err(e) =
            arboard::Clipboard::new().and_then(|mut c| c.set_text(row.destination.to_string()))
        {
            w.set_notice(e.to_string().into())
        }
    }
}

#[test]
fn tracks_closed_rows_without_double_counting() {
    let mut t = Table::default();
    let table = FlowTable::default();
    let mut flow:Flow=serde_json::from_value(serde_json::json!({"id":1,"host":"example.org","port":443,"client_port":55555,"listener_port":8080,"route":"proxy","connect_ms":10,"closed":false,"rx_bytes":8,"tx_bytes":3})).unwrap();
    t.ingest(1, &[flow.clone()], &table, true);
    t.ingest(1, &[flow.clone()], &table, true);
    assert_eq!(t.rows.len(), 1);
    assert!(t.summary(true).iter().any(|s| s.contains("11 B")));
    flow.closed = true;
    t.ingest(1, &[flow.clone()], &table, true);
    t.clear();
    t.ingest(1, &[flow.clone()], &table, true);
    assert!(t.rows.is_empty());
    t.ingest(2, &[flow], &table, true);
    assert_eq!(t.rows.len(), 1);
}
