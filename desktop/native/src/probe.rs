use openppp2_client_core::{
    connection::ConnectionSnapshot,
    pinger::probe_endpoint,
    service::{BootstrapPayload, ClientService},
};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Run {
    session: u64,
    connected_at: u64,
}

fn connected(c: &ConnectionSnapshot) -> Option<Run> {
    if c.status != "connected" || c.pid.is_none() || c.requested_stop {
        return None;
    }
    Some(Run {
        session: c.session_id,
        connected_at: c.connected_at?,
    })
}

#[derive(Default)]
pub struct Probe {
    run: Option<Run>,
    ms: Option<u32>,
}

impl Probe {
    pub fn latency(&self) -> Option<u32> {
        self.ms
    }

    fn begin(&mut self, c: &ConnectionSnapshot) -> Option<Run> {
        let next = connected(c);
        if next == self.run {
            return None;
        }
        self.run = next;
        self.ms = None;
        next
    }

    pub fn observe(&mut self, service: &ClientService, b: &BootstrapPayload) {
        let Some(run) = self.begin(&b.connection) else {
            return;
        };
        let Some(target) = service.session_endpoint(run.session) else {
            return;
        };
        let node = b.current_node_id.clone();
        let _ = std::thread::Builder::new()
            .name("node-latency".into())
            .spawn(move || {
                let Some(ms) = probe_endpoint(&target, Duration::from_secs(3)) else {
                    return;
                };
                let _ = slint::invoke_from_event_loop(move || {
                    crate::with_app(move |a| {
                        if a.view.probe.run != Some(run)
                            || a.service
                                .connection_snapshot()
                                .ok()
                                .as_ref()
                                .and_then(connected)
                                != Some(run)
                        {
                            return;
                        }
                        a.view.probe.ms = Some(ms);
                        let mut data = a.bridge.0.lock().unwrap();
                        if let Some(node) = node {
                            data.latency.insert(node, Some(ms));
                        }
                        data.dirty = true;
                    })
                });
            });
    }
}

#[test]
fn once_per_connected_period_and_reject_old_results() {
    let mut probe = Probe::default();
    let mut c = ConnectionSnapshot {
        session_id: 8,
        pid: Some(42),
        status: "connecting".into(),
        ..Default::default()
    };
    assert!(probe.begin(&c).is_none());
    c.status = "connected".into();
    c.connected_at = Some(1000);
    let first = probe.begin(&c).unwrap();
    probe.ms = Some(15);
    assert!(probe.begin(&c).is_none());
    assert_eq!(probe.latency(), Some(15));
    c.status = "reconnecting".into();
    assert!(probe.begin(&c).is_none());
    assert_eq!(probe.latency(), None);
    c.status = "connected".into();
    c.connected_at = Some(2000);
    assert!(probe.begin(&c).unwrap() != first);
    c.session_id += 1;
    assert!(probe.begin(&c).is_some());
    c.requested_stop = true;
    assert!(probe.begin(&c).is_none());
    assert!(probe.run.is_none());
}
