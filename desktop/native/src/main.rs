#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod bridge;
mod commands;
mod connections;
mod i18n;
mod legacy;
#[cfg(feature = "live-test")]
mod live;
mod models;
mod multipath;
mod node_options;
mod options;
mod probe;
mod routing;
mod sidebar;
mod traffic;
#[cfg(windows)]
mod tray;
mod view;
use commands::{Request, Response};
use openppp2_client_core::{lifecycle::CloseAction, service::ClientService};
use slint::ComponentHandle;
use std::{cell::RefCell, path::PathBuf, sync::Arc, time::Duration};
slint::include_modules!();

struct App {
    snapshot: Option<openppp2_client_core::service::BootstrapPayload>,
    service: Arc<ClientService>,
    bridge: Arc<bridge::Bridge>,
    view: view::View,
    window: Option<AppWindow>,
    #[cfg(windows)]
    tray: tray::Tray,
    busy: bool,
    quit: bool,
}
thread_local! {static APP:RefCell<Option<App>>=const{RefCell::new(None)};}
fn with_app(f: impl FnOnce(&mut App) + 'static) {
    APP.with(|a| {
        let Ok(mut slot) = a.try_borrow_mut() else {
            // Native window messages can synchronously trigger a second callback.
            slint::Timer::single_shot(Duration::ZERO, move || with_app(f));
            return;
        };
        if let Some(app) = slot.as_mut() {
            f(app)
        }
    })
}
impl App {
    fn render(&mut self) {
        self.snapshot = None;
        self.refresh_telemetry();
    }
    fn refresh_telemetry(&mut self) {
        if let Some(w) = &self.window {
            let result = if let Some(mut cached) = self.snapshot.take() {
                self.service.connection_snapshot().map(|connection| {
                    cached.connection = connection;
                    cached
                })
            } else {
                self.view.kernel_version = self.service.kernel_version();
                self.service.bootstrap()
            };
            match result {
                Ok(b) => {
                    let snapshot = self.snapshot.insert(b);
                    self.view.probe.observe(&self.service, snapshot);
                    let mut d = self.bridge.0.lock().unwrap();
                    d.dirty = false;
                    self.view.render(w, snapshot, &mut d);
                    #[cfg(windows)]
                    self.tray.set_language(w.get_english());
                }
                Err(e) => w.set_notice(e.into()),
            }
        }
    }
    fn show(&mut self) -> Result<(), slint::PlatformError> {
        if self.window.is_none() {
            let w = AppWindow::new()?;
            if !self.view.policy_draft.is_empty() {
                let draft = std::mem::take(&mut self.view.policy_draft);
                w.set_raw_policy(routing::refresh(&w, &draft).is_err());
                w.set_policy_draft(draft.into());
            }
            w.on_command(|key| {
                if key == "close" {
                    slint::Timer::single_shot(Duration::ZERO, || dispatch("close"));
                } else {
                    dispatch(key.as_str())
                }
            });
            w.on_copy_field(sidebar::copy);
            w.on_refresh(|| {
                slint::Timer::single_shot(Duration::ZERO, || with_app(App::render));
            });
            w.on_select(|i| {
                with_app(move |a| {
                    if let Some(w) = &a.window {
                        if let Some(action) = a.view.select(w, i) {
                            a.run(&action)
                        }
                    }
                })
            });
            w.window().on_close_requested(|| {
                slint::Timer::single_shot(Duration::ZERO, || dispatch("close"));
                slint::CloseRequestResponse::KeepWindowShown
            });
            self.window = Some(w);
            self.render();
        }
        self.window.as_ref().unwrap().show()
    }
    fn run(&mut self, key: &str) {
        match key {
            "move" | "minimize" | "maximize" => {
                if let Some(w) = &self.window {
                    match key {
                        "minimize" => w.window().set_minimized(true),
                        "maximize" => {
                            let zoomed = !w.window().is_maximized();
                            w.window().set_maximized(zoomed);
                            w.set_zoomed(zoomed);
                        }
                        #[cfg(windows)]
                        _ => tray::drag_window(),
                        #[cfg(not(windows))]
                        _ => (),
                    }
                }
                return;
            }
            "quit" => {
                if self.busy {
                    self.quit = true;
                    return;
                }
                self.service.prepare_exit();
                let _ = slint::quit_event_loop();
                return;
            }
            "close"
                if !cfg!(windows) || matches!(self.service.close_action(), CloseAction::Exit) =>
            {
                return self.run("quit")
            }
            "visibility" if self.window.is_none() => return self.run("show"),
            "visibility" | "close" => {
                if let Some(w) = self.window.take() {
                    self.view.policy_draft = w.get_policy_draft().into();
                    let _ = w.hide();
                }
                self.view.rows.clear();
                self.snapshot = None;
                return;
            }
            "show" => {
                let _ = self.show();
                return;
            }
            _ => (),
        }
        if self.busy {
            return;
        }
        let mut r = Request {
            action: key.into(),
            node: self.view.node.clone(),
            source: self.view.source.clone(),
            editor: self.view.editor.clone(),
            ..Default::default()
        };
        if let Some(w) = &self.window {
            r.page = w.get_page();
            if r.page == 2 && matches!(key, "policy" | "check" | "explain" | "rule:mode") {
                if let Err(e) = routing::flush(w) {
                    w.set_notice(e.into());
                    return;
                }
                let o = w.get_routing_options();
                r.network = o.network.into();
                if key == "explain" && !o.port.trim().is_empty() {
                    match o.port.trim().parse::<u16>() {
                        Ok(n) if n > 0 => r.port = Some(n),
                        _ => {
                            w.set_notice("端口范围 1–65535".into());
                            return;
                        }
                    }
                }
            }
            r.draft = if r.page == 2 {
                w.get_policy_draft()
            } else if r.page == 5 {
                r.editor = w.get_settings_kind().into();
                w.get_settings_draft()
            } else {
                w.get_draft()
            }
            .into();
            r.target = w.get_target().into();
            if r.page == 5 && matches!(key, "save" | "options-mode") {
                match options::sync(
                    w,
                    &r.editor,
                    &r.draft,
                    self.snapshot.as_ref(),
                    key == "options-mode",
                ) {
                    Ok(draft) => r.draft = draft,
                    Err(e) => {
                        w.set_notice(e.into());
                        return;
                    }
                }
                if key == "options-mode" {
                    return;
                }
            }
            if let Some(prefix) = key.strip_prefix("prefix:") {
                let old = w.get_rule_body();
                let body = ["=", "*.", "keyword:", "regexp:", "set:"]
                    .iter()
                    .find_map(|p| old.strip_prefix(p))
                    .unwrap_or(old.as_str());
                w.set_rule_body(format!("{prefix}{body}").into());
                return;
            }
            if let Some(cmd) = key.strip_prefix("dns:") {
                let result = routing::dns(w, cmd);
                w.set_notice(result.err().unwrap_or_default().into());
                return;
            }
            if let Some(cmd) = key.strip_prefix("rule:") {
                let result = if cmd == "mode" {
                    if w.get_raw_policy() {
                        routing::refresh(w, &r.draft).map(|_| w.set_raw_policy(false))
                    } else {
                        w.set_raw_policy(true);
                        Ok(())
                    }
                } else {
                    routing::apply(w, cmd)
                };
                w.set_notice(result.err().unwrap_or_default().into());
                return;
            }
            if key == "delete" {
                let selected = if r.editor == "source" {
                    &r.source
                } else {
                    &r.node
                };
                let draft = serde_json::from_str::<serde_json::Value>(&r.draft).unwrap_or_default();
                if draft["id"].as_str() != Some(selected.as_str()) {
                    w.set_notice("请选择已保存的记录".into());
                    return;
                }
            }
            if key == "delete"
                && (r.editor.is_empty()
                    || (r.editor == "source" && r.source.is_empty())
                    || (r.editor == "node" && r.node.is_empty()))
            {
                w.set_notice("请选择已保存的手动节点或订阅".into());
                return;
            }
            if r.page == 1 && matches!(key, "save" | "export" | "psk" | "edit-mode") {
                let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&r.draft) else {
                    w.set_notice("Invalid JSON".into());
                    return;
                };
                if !w.get_advanced() {
                    if let Err(e) = view::merge_fields(
                        &mut v,
                        &r.editor,
                        w.get_edit_name().as_str(),
                        w.get_edit_address().as_str(),
                        w.get_edit_subtitle().as_str(),
                        w.get_source_enabled(),
                    )
                    .and_then(|_| {
                        node_options::merge(
                            &mut v,
                            &r.editor,
                            &w.get_node_options(),
                            w.get_english(),
                        )
                    }) {
                        w.set_notice(e.into());
                        return;
                    }
                    r.draft = serde_json::to_string_pretty(&v).unwrap();
                    w.set_draft(r.draft.clone().into());
                    if key == "edit-mode" {
                        w.set_advanced(true);
                        return;
                    }
                } else if key == "edit-mode" {
                    view::load_form(w, &r.editor, &v);
                    return;
                }
                if key == "save" {
                    if let Err(error) = node_options::validate(&v, &r.editor, w.get_english()) {
                        w.set_notice(error.into());
                        return;
                    }
                }
            }
            match key {
                "clear-closed" => {
                    self.view.table.clear();
                    self.view.table.render(w);
                    return;
                }
                "copy-flow" => return connections::copy(w),
                "flow-up" | "flow-down" => return connections::navigate(w, key == "flow-down"),
                "clear" => {
                    self.bridge.0.lock().unwrap().logs.clear();
                    return self.render();
                }
                "sort" => {
                    self.view.sort = !self.view.sort;
                    return self.render();
                }
                "copy" | "export" => {
                    if r.page == 4 {
                        r.draft = self
                            .bridge
                            .0
                            .lock()
                            .unwrap()
                            .filtered_logs(w.get_filter().as_str(), w.get_query().as_str())
                            .join("\n");
                    }
                    if key == "copy" {
                        let text = if r.page == 4 {
                            r.draft
                        } else {
                            w.get_selected().to_string()
                        };
                        if let Err(e) = arboard::Clipboard::new().and_then(|mut c| c.set_text(text))
                        {
                            w.set_notice(e.to_string().into())
                        }
                        return;
                    }
                }
                _ => (),
            }
            w.set_notice("…".into());
        }
        self.busy = true;
        let page = r.page;
        let saving = key == "save";
        let service = self.service.clone();
        std::thread::spawn(move || {
            let result = commands::execute(&service, r);
            let _ = slint::invoke_from_event_loop(move || {
                with_app(move |a| {
                    a.busy = false;
                    if a.quit || matches!(result, Ok(Response::Exit)) {
                        return a.run("quit");
                    }
                    if let Some(w) = &a.window {
                        w.set_notice("".into());
                        match result {
                            Ok(Response::Recovered) => w.set_notice(
                                if w.get_english() {
                                    "No pending recovery"
                                } else {
                                    "网络检查完成，无待恢复项"
                                }
                                .into(),
                            ),
                            Ok(Response::Done) if saving => w.set_notice(
                                if w.get_english() {
                                    "Saved"
                                } else {
                                    "已保存"
                                }
                                .into(),
                            ),
                            Ok(Response::Edit(..) | Response::Report(_))
                                if w.get_page() != page =>
                            {
                                ()
                            }
                            Ok(Response::Edit(kind, text)) => {
                                if page == 2 {
                                    w.set_policy_output("".into());
                                    w.set_raw_policy(routing::refresh(w, &text).is_err());
                                }
                                if page == 1 {
                                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text)
                                    {
                                        let id = v["id"].as_str().unwrap_or_default().to_string();
                                        if kind == "source" {
                                            a.view.source = id;
                                        } else {
                                            a.view.source.clear();
                                            a.view.node = id;
                                        }
                                        view::load_form(w, &kind, &v);
                                    }
                                }
                                if page == 5 {
                                    options::load(w, &kind, &text, a.snapshot.as_ref());
                                }
                                if page == 2 {
                                    w.set_policy_draft(text.into())
                                } else if page == 5 {
                                    w.set_settings_draft(text.into())
                                } else {
                                    a.view.editor = kind;
                                    w.set_draft(text.into())
                                }
                            }
                            Ok(Response::Report(text)) if page == 2 => {
                                w.set_policy_output(text.into())
                            }
                            Ok(Response::Report(text)) => {
                                w.set_settings_kind("".into());
                                w.set_notice(text.lines().next().unwrap_or("").into());
                                w.set_settings_draft(text.into())
                            }
                            Err(e) => w.set_notice(bridge::safe_log(&e).into()),
                            _ => (),
                        }
                    } else if let Err(e) = result {
                        a.bridge.0.lock().unwrap().error = Some(bridge::safe_log(&e));
                        let _ = a.show();
                    }
                    a.render();
                })
            });
        });
    }
}
fn dispatch(key: &str) {
    let key = key.to_owned();
    with_app(move |a| a.run(&key))
}
fn install_diagnostics() {
    let Some(dir) = std::env::var_os("LOCALAPPDATA") else {
        return;
    };
    let dir = PathBuf::from(dir).join("OpenPPP2");
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Some(loc) = info.location() {
            let source = loc.file().rsplit(['/', '\\']).next().unwrap_or("unknown");
            let kind = match info.payload_as_str().unwrap_or("") {
                s if s.contains("borrow") => "borrow",
                s if s.contains("bounds") => "bounds",
                s if s.contains("overflow") => "overflow",
                _ => "panic",
            };
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::fs::write(
                dir.join("last-panic.txt"),
                format!(
                    "pid={} {kind} {source}:{}:{}",
                    std::process::id(),
                    loc.line(),
                    loc.column()
                ),
            );
        }
        previous(info)
    }));
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    install_diagnostics();
    let smoke = std::env::args().any(|a| a == "--smoke");
    let dir = if smoke {
        std::env::temp_dir().join(format!("openppp2-smoke-{}", std::process::id()))
    } else {
        PathBuf::from(std::env::var_os("APPDATA").ok_or("APPDATA")?).join("org.openppp2.client")
    };
    #[cfg(feature = "live-test")]
    let live = if std::env::args().any(|a| a == "--live") {
        Some(live::prepare()?)
    } else {
        None
    };
    #[cfg(feature = "live-test")]
    let dir = live.as_ref().map(|v| v.0.clone()).unwrap_or(dir);
    let bridge = Arc::new(bridge::Bridge::default());
    let service = match ClientService::new(dir, bridge.clone()) {
        Ok(s) => s,
        Err(e) if e == openppp2_client_core::windows::ALREADY_RUNNING => {
            openppp2_client_core::windows::activate_existing(
                "OpenPPP2 Client",
                "OpenPPP2 已在运行",
            );
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    let mut app = App {
        snapshot: None,
        service,
        bridge,
        view: Default::default(),
        window: None,
        #[cfg(windows)]
        tray: tray::install()?,
        busy: false,
        quit: false,
    };
    app.show()?;
    APP.with(|a| *a.borrow_mut() = Some(app));
    if let Some(path) =
        std::env::args().find_map(|arg| arg.strip_prefix("--elevated-ready=").map(PathBuf::from))
    {
        std::fs::write(path, b"ready")?;
    }
    let timer = slint::Timer::default();
    let ticks = std::rc::Rc::new(std::cell::Cell::new(0i32));
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_secs(1),
        move || {
            let ticks = ticks.clone();
            with_app(move |a| {
                if let Some(w) = &a.window {
                    ticks.set(ticks.get().saturating_add(1i32));
                    if !w.get_paused() && ticks.get() >= w.get_interval() {
                        ticks.set(0);
                        if a.bridge.0.lock().unwrap().dirty {
                            a.refresh_telemetry()
                        }
                    }
                }
            })
        },
    );
    #[cfg(feature = "live-test")]
    let sampler = slint::Timer::default();
    #[cfg(feature = "live-test")]
    if live.is_some() {
        dispatch("toggle");
        let path = live.as_ref().unwrap().0.join("state.txt");
        let soak = std::env::args().any(|arg| arg == "--soak");
        let stability = !soak && std::env::args().any(|arg| arg == "--stability");
        let duration = if soak {
            7230
        } else if stability {
            125
        } else {
            36
        };
        if !soak {
            let file = live.as_ref().unwrap().0.join("flow-check.csv");
            for second in 5..16 {
                let file = file.clone();
                slint::Timer::single_shot(Duration::from_secs(second), move || {
                    with_app(move |a| {
                        if let Some(window) = &a.window {
                            live::record_flow_check(window, &file, second);
                        }
                    });
                });
            }
        }
        sampler.start(
            slint::TimerMode::Repeated,
            Duration::from_secs(5),
            move || {
                let path = path.clone();
                with_app(move |a| {
                    if let Ok(connection) = a.service.connection_snapshot() {
                        let _ = std::fs::write(
                            &path,
                            format!(
                                "{} {} {} {}",
                                connection.status,
                                connection.pid.unwrap_or_default(),
                                a.window.is_some(),
                                connection.stats.map(|s| s.active_links).unwrap_or_default()
                            ),
                        );
                    }
                })
            },
        );
        let transitions = if stability {
            vec![]
        } else if soak {
            (60..=7200).step_by(60).collect::<Vec<_>>()
        } else {
            vec![16, 26]
        };
        for (i, second) in transitions.into_iter().enumerate() {
            let root = live.as_ref().unwrap().0.clone();
            slint::Timer::single_shot(Duration::from_secs(second), move || {
                if i % 2 == 0 {
                    with_app(|a| {
                        if a.window.is_some() {
                            a.run("visibility")
                        }
                    });
                } else {
                    let start = std::time::Instant::now();
                    dispatch("show");
                    let elapsed = start.elapsed().as_micros();
                    let _ = std::fs::write(root.join("restore.txt"), format!("{i} {elapsed}"));
                }
            });
        }
        slint::Timer::single_shot(Duration::from_secs(duration), || dispatch("quit"));
    }
    if smoke {
        #[cfg(feature = "live-test")]
        if std::env::args().any(|arg| arg == "--layout-preview") {
            slint::Timer::single_shot(Duration::from_millis(500), || {
                with_app(|a| {
                    if let Some(w) = &a.window {
                        let page = std::env::args()
                            .find_map(|s| s.strip_prefix("--preview-page=")?.parse::<i32>().ok())
                            .unwrap_or_default();
                        if (1..=5).contains(&page) {
                            w.set_page(page);
                        } else {
                            view::preview(w);
                        }
                    }
                })
            });
        }
        for (i, key) in [(6, "visibility"), (11, "show"), (16, "quit")] {
            slint::Timer::single_shot(Duration::from_secs(i), move || dispatch(key));
        }
    }
    slint::run_event_loop_until_quit()?;
    with_app(|a| a.service.prepare_exit());
    APP.with(|a| a.borrow_mut().take());
    Ok(())
}
