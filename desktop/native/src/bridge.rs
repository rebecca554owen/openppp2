use openppp2_client_core::{
    process::{ProcessEvent, ProcessMessage},
    service::EventSink,
    stats::StatsView,
    telemetry::Severity,
};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::Mutex,
};

#[derive(Default)]
pub struct Data {
    pub session: u64,
    pub history: VecDeque<StatsView>,
    pub logs: VecDeque<String>,
    pub latency: BTreeMap<String, Option<u32>>,
    pub error: Option<String>,
    pub dirty: bool,
}

impl Data {
    fn log(&mut self, level: Severity, message: &str) {
        let seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if self.logs.len() >= 500 {
            self.logs.pop_front();
        }
        self.logs.push_back(format!(
            "{level:?}   {:02}:{:02}:{:02}Z   {}",
            seconds / 3600 % 24,
            seconds / 60 % 60,
            seconds % 60,
            safe_log(message)
        ));
    }

    pub fn filtered_logs(&self, level: &str, query: &str) -> Vec<String> {
        let query = query.to_lowercase();
        self.logs
            .iter()
            .rev()
            .filter(|line| level.is_empty() || line.split_whitespace().next() == Some(level))
            .filter(|line| line.to_lowercase().contains(&query))
            .cloned()
            .collect()
    }
}

pub fn safe_log(line: &str) -> String {
    let mut cleaned = String::new();
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' && chars.next_if_eq(&'[').is_some() {
            for code in chars.by_ref() {
                if ('@'..='~').contains(&code) {
                    break;
                }
            }
        } else if !ch.is_control() {
            cleaned.push(ch);
        }
    }
    let key = cleaned.to_ascii_lowercase();
    if key
        .split(|c: char| !c.is_ascii_hexdigit())
        .any(|word| word.len() >= 32)
    {
        return "[redacted]".into();
    }
    if [
        "://",
        "authorization",
        "password",
        "psk",
        "token",
        "secret",
        "key",
        "cookie",
        "credential",
        "bearer",
        "passwd",
        "api_key",
        "sessionid",
        "proxy-authenticate",
        "密钥",
        "密码",
        "令牌",
        "?",
        "@",
        "{",
        "-----",
    ]
    .iter()
    .any(|s| key.contains(s))
    {
        "[redacted]".into()
    } else {
        cleaned.chars().take(512).collect()
    }
}

#[derive(Default)]
pub struct Bridge(pub Mutex<Data>);
impl EventSink for Bridge {
    fn stream_stats(&self) -> bool {
        true
    }
    fn on_process_event(&self, msg: ProcessMessage) {
        #[cfg(feature = "live-test")]
        static DIAGNOSTICS: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
            std::env::args().any(|a| a == "--live") && !std::env::args().any(|a| a == "--soak")
        });
        #[cfg(feature = "live-test")]
        if *DIAGNOSTICS {
            use std::io::Write;
            let path = std::env::temp_dir()
                .join(format!("openppp2-live-{}", std::process::id()))
                .join("diagnostic.txt");
            let category = match &msg.event {
                ProcessEvent::Exited(exit) => Some(format!("exit {:?}", exit.code)),
                ProcessEvent::Telemetry(t) => {
                    let line = t.message.to_ascii_lowercase();
                    const ERRORS: &str = include_str!("../../../ppp/diagnostics/ErrorCodes.def");
                    for entry in ERRORS.lines().filter_map(|s| s.strip_prefix("X(")) {
                        let Some((name, tail)) = entry.split_once(',') else {
                            continue;
                        };
                        let Some(label) = tail.split('"').nth(1) else {
                            continue;
                        };
                        if !label.is_empty() && line.contains(&label.to_ascii_lowercase()) {
                            if let Ok(mut file) = std::fs::OpenOptions::new()
                                .create(true)
                                .append(true)
                                .open(&path)
                            {
                                let _ = writeln!(file, "{name}");
                            }
                        }
                    }
                    ["failed", "invalid", "error", "denied", "missing", "unable"]
                        .iter()
                        .any(|k| line.contains(k))
                        .then(|| {
                            [
                                "config",
                                "auth",
                                "key",
                                "file",
                                "version",
                                "network",
                                "socket",
                                "permission",
                                "policy",
                                "service",
                                "dns",
                                "driver",
                                "license",
                                "proxy",
                                "listen",
                                "argument",
                                "port",
                                "failed",
                                "invalid",
                                "error",
                                "missing",
                            ]
                            .into_iter()
                            .filter(|k| line.contains(k))
                            .collect::<Vec<_>>()
                            .join(" ")
                        })
                }
                _ => None,
            };
            if let Some(label) = category {
                if let Ok(mut file) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                {
                    let _ = writeln!(file, "{label}");
                }
            }
        }
        let mut d = self.0.lock().unwrap();
        if msg.session_id < d.session {
            return;
        }
        if msg.session_id > d.session {
            d.session = msg.session_id;
            d.history.clear();
        }
        match msg.event {
            ProcessEvent::Stats(stats) => {
                if d.history.back().map(|s| &s.phase) != Some(&stats.phase) {
                    let level = match stats.phase.as_str() {
                        "connected" => Severity::Success,
                        "failed" | "error" => Severity::Error,
                        _ => Severity::Info,
                    };
                    d.log(level, &format!("ppp · {}", stats.phase));
                }
                if stats.last_error.code != 0
                    && d.history.back().map(|s| s.last_error.code) != Some(stats.last_error.code)
                {
                    d.log(
                        Severity::Error,
                        &format!("ppp · error {}", stats.last_error.code),
                    );
                }
                // Keep the one-minute chart history free of per-flow strings.
                if let Some(last) = d.history.back_mut() {
                    last.connections = Vec::new();
                }
                if d.history.len() >= 60 {
                    d.history.pop_front();
                }
                d.history.push_back(stats);
            }
            ProcessEvent::Telemetry(t) => d.log(t.severity, &t.message),
            ProcessEvent::State(s) => {
                let level = match s.status.as_str() {
                    "recovery_pending" | "stop_timeout" | "error" => Severity::Error,
                    "connected" => Severity::Success,
                    _ => Severity::Info,
                };
                d.log(level, &format!("ppp · {}", s.status));
            }
            ProcessEvent::Exited(exit) => {
                let level = if exit.success && !exit.recovery_pending {
                    Severity::Info
                } else {
                    Severity::Error
                };
                let code = exit
                    .code
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "unknown".into());
                d.log(
                    level,
                    &format!(
                        "ppp · exited · {:?} · code {code}{}{}",
                        exit.reason,
                        if exit.timed_out { " · timeout" } else { "" },
                        if exit.recovery_pending {
                            " · recovery_pending"
                        } else {
                            ""
                        }
                    ),
                );
            }
        }
        d.dirty = true;
    }
    fn on_latency_update(&self, values: &BTreeMap<String, Option<u32>>) {
        let mut d = self.0.lock().unwrap();
        d.latency.extend(values.clone());
        d.dirty = true;
    }
    fn on_tray_error(&self, msg: String) {
        let mut d = self.0.lock().unwrap();
        d.log(Severity::Error, &msg);
        d.error = Some(safe_log(&msg));
        d.dirty = true;
    }
    fn on_tray_phase(&self, _: &str) {}
}
#[test]
fn silent_kernel_reports_state_and_exit_in_filtered_logs() {
    use openppp2_client_core::process::{ExitInfo, ExitReason};
    let sink = Bridge::default();
    let emit = |event| {
        sink.on_process_event(ProcessMessage {
            session_id: 1,
            event,
            connection: Default::default(),
        })
    };
    emit(ProcessEvent::State(
        openppp2_client_core::connection::ConnectionSnapshot {
            status: "starting".into(),
            ..Default::default()
        },
    ));
    let mut sampler = openppp2_client_core::stats::StatsSampler::default();
    let line = r#"{"type":"ppp-stats","version":1,"monotonic_ms":1000,"rx_bytes":0,"tx_bytes":0,"link":{"quality_percent":100,"grade":"Good","error_count":0,"success_count":1},"runtime":{"phase":"connected","role":"client"}}"#;
    for _ in 0..2 {
        emit(ProcessEvent::Stats(sampler.consume_line(line).unwrap()));
    }
    emit(ProcessEvent::Exited(ExitInfo {
        code: Some(7),
        success: false,
        reason: ExitReason::Natural,
        timed_out: false,
        recovery_pending: false,
    }));
    let data = sink.0.lock().unwrap();
    assert_eq!(data.filtered_logs("Info", "starting").len(), 1);
    assert_eq!(data.filtered_logs("Success", "connected").len(), 1);
    assert_eq!(data.filtered_logs("Error", "code 7").len(), 1);
    assert_eq!(data.logs.len(), 3);
}

#[test]
fn suppresses_sensitive_logs() {
    for line in [
        "token=sample",
        "https://example.org",
        "PSK file",
        "Authorization: x",
        "0123456789abcdef0123456789abcdef",
        "to\x1b[32mken=sample",
    ] {
        assert_eq!(safe_log(line), "[redacted]")
    }
    assert_eq!(safe_log("connected"), "connected");
    assert_eq!(safe_log("\x1b[32mconnected\x1b[0m"), "connected");
}

#[test]
fn log_view_filters_newest_first_after_redaction() {
    let mut data = Data::default();
    for (level, raw) in [
        ("Info", "TCP open"),
        ("Error", "tcp failed"),
        ("Info", "TCP closed"),
        ("Info", "密码=sample"),
    ] {
        data.logs.push_back(format!("{level}   {}", safe_log(raw)));
    }
    assert_eq!(
        data.filtered_logs("Info", "tcp"),
        ["Info   TCP closed", "Info   TCP open"]
    );
    assert_eq!(data.filtered_logs("", "FAILED"), ["Error   tcp failed"]);
    assert!(data.filtered_logs("", "sample").is_empty());
    assert_eq!(data.filtered_logs("", "")[0], "Info   [redacted]");
}
