use crate::{
    connection::ConnectionSnapshot,
    lifecycle::{CloseAction, TrayPrimaryAction},
    manual_nodes::ManualNodeInput,
    policy::PolicyReport,
    service::*,
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent, Wry};

type DesktopState = Arc<ClientService>;
#[derive(Clone)]
struct TrayItems {
    status: MenuItem<Wry>,
    primary: MenuItem<Wry>,
}

struct TauriSink(AppHandle);
impl EventSink for TauriSink {
    fn on_process_event(&self, event: crate::process::ProcessMessage) {
        let _ = self.0.emit("client://process", event);
    }
    fn on_latency_update(&self, values: &BTreeMap<String, Option<u32>>) {
        let _ = self.0.emit("client://latency", values);
    }
    fn on_tray_error(&self, message: String) {
        let _ = self.0.emit("client://tray-error", message);
    }
    fn on_tray_phase(&self, phase: &str) {
        let items = self
            .0
            .state::<Mutex<Option<TrayItems>>>()
            .lock()
            .ok()
            .and_then(|v| v.clone());
        if let Some(items) = items {
            let running = !["disconnected", "error"].contains(&phase);
            let _ = items
                .primary
                .set_text(if running { "断开连接" } else { "连接" });
            let _ = items.status.set_text(if phase == "disconnected" {
                "状态：未连接".to_string()
            } else {
                format!("OpenPPP2: {phase}")
            });
        }
    }
}
#[tauri::command]
fn client_save_subscription(
    source: crate::preferences::SubscriptionSource,
    state: State<'_, DesktopState>,
) -> Result<SubscriptionPayload, String> {
    state.save_subscription(source)
}

#[tauri::command]
fn client_delete_subscription(
    source_id: String,
    state: State<'_, DesktopState>,
) -> Result<SubscriptionPayload, String> {
    state.delete_subscription(source_id)
}

#[tauri::command]
fn client_update_network(
    overrides: Value,
    state: State<'_, DesktopState>,
) -> Result<Value, String> {
    state.update_network(overrides)
}

#[tauri::command]
fn client_restore_proxy(force: bool, state: State<'_, DesktopState>) -> Result<(), String> {
    state.restore_proxy(force)
}

#[tauri::command]
fn client_retry_recovery(state: State<'_, DesktopState>) -> Result<RecoveryPayload, String> {
    state.retry_recovery()
}

#[tauri::command]
async fn client_pick_executable() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || ClientService::pick_executable())
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn client_elevate(app: AppHandle, state: State<'_, DesktopState>) -> Result<(), String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || state.elevate())
        .await
        .map_err(|error| error.to_string())??;
    app.exit(0);
    Ok(())
}

#[tauri::command]
async fn client_kernel_info(state: State<'_, DesktopState>) -> Result<Value, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || state.kernel_info())
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
fn client_preview(
    node_id: Option<String>,
    state: State<'_, DesktopState>,
) -> Result<Value, String> {
    state.preview(node_id)
}

#[tauri::command]
fn client_open_data(state: State<'_, DesktopState>) -> Result<(), String> {
    state.open_data()
}

#[tauri::command]
fn client_bootstrap(state: State<'_, DesktopState>) -> Result<BootstrapPayload, String> {
    state.bootstrap()
}

#[tauri::command]
async fn subscription_refresh(
    url: String,
    source_id: Option<String>,
    state: State<'_, DesktopState>,
) -> Result<SubscriptionPayload, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || state.refresh_subscription(url, source_id))
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn client_probe_latency(
    node_ids: Option<Vec<String>>,
    state: State<'_, DesktopState>,
) -> Result<BTreeMap<String, Option<u32>>, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || state.probe_latency(node_ids))
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
fn client_connect(
    node_id: String,
    state: State<'_, DesktopState>,
) -> Result<ConnectPayload, String> {
    state.connect(node_id)
}

#[tauri::command(async)]
fn client_disconnect(state: State<'_, DesktopState>) -> Result<ConnectionSnapshot, String> {
    state.disconnect()
}

#[tauri::command]
fn client_update_config(config: String, state: State<'_, DesktopState>) -> Result<(), String> {
    state.update_config(config)
}

#[tauri::command]
fn client_update_client_config(
    config: String,
    options: Value,
    state: State<'_, DesktopState>,
) -> Result<BTreeMap<String, Value>, String> {
    state.update_client_config(config, options)
}

#[tauri::command]
fn client_upsert_manual_node(
    node: ManualNodeInput,
    state: State<'_, DesktopState>,
) -> Result<SubscriptionPayload, String> {
    state.upsert_manual_node(node)
}

#[tauri::command]
fn client_delete_manual_node(
    node_id: String,
    state: State<'_, DesktopState>,
) -> Result<SubscriptionPayload, String> {
    state.delete_manual_node(node_id)
}

#[tauri::command]
fn client_update_launch_options(
    options: Value,
    state: State<'_, DesktopState>,
) -> Result<BTreeMap<String, Value>, String> {
    state.update_launch_options(options)
}

#[tauri::command]
fn client_update_setting(
    key: String,
    value: Value,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state.update_setting(key, value)
}

#[tauri::command]
fn client_toggle_favorite(node_id: String, state: State<'_, DesktopState>) -> Result<(), String> {
    state.toggle_favorite(node_id)
}

#[tauri::command(async)]
fn policy_load(state: State<'_, DesktopState>) -> Result<PolicyPayload, String> {
    state.policy_load()
}

#[tauri::command(async)]
fn policy_set_enabled(enabled: bool, state: State<'_, DesktopState>) -> Result<bool, String> {
    state.policy_set_enabled(enabled)
}

#[tauri::command(async)]
fn policy_save(
    policy: Value,
    rules: String,
    state: State<'_, DesktopState>,
) -> Result<PolicyDraftPayload, String> {
    state.policy_save(policy, rules)
}

#[tauri::command(async)]
fn policy_check(
    policy: Value,
    rules: String,
    state: State<'_, DesktopState>,
) -> Result<PolicyReport, String> {
    state.policy_check(policy, rules)
}

#[tauri::command(async)]
fn policy_explain(
    policy: Value,
    rules: String,
    target: String,
    network: String,
    port: Option<u16>,
    state: State<'_, DesktopState>,
) -> Result<PolicyReport, String> {
    state.policy_explain(policy, rules, target, network, port)
}

#[tauri::command(async)]
fn policy_init(
    template: String,
    geoip: Option<String>,
    geosite: Option<String>,
    state: State<'_, DesktopState>,
) -> Result<PolicyDraftPayload, String> {
    state.policy_init(template, geoip, geosite)
}

#[tauri::command(async)]
fn policy_migrate(state: State<'_, DesktopState>) -> Result<PolicyDraftPayload, String> {
    state.policy_migrate()
}

#[tauri::command(async)]
fn policy_status(state: State<'_, DesktopState>) -> Result<PolicyReport, String> {
    state.policy_status()
}

#[tauri::command(async)]
fn policy_update(state: State<'_, DesktopState>) -> Result<PolicyReport, String> {
    state.policy_update()
}

#[tauri::command(async)]
fn policy_reset_fake_ip(state: State<'_, DesktopState>) -> Result<String, String> {
    state.policy_reset_fake_ip()
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn handle_tray_primary(app: &AppHandle) -> Result<(), String> {
    let state = app.state::<DesktopState>();
    match state.tray_action()? {
        TrayPrimaryAction::Connect(node_id) => {
            state.connect(node_id)?;
        }
        TrayPrimaryAction::Disconnect => {
            let app = app.clone();
            std::thread::spawn(move || {
                let state = app.state::<DesktopState>();
                match state.disconnect() {
                    Ok(_) => TauriSink(app.clone()).on_tray_phase("disconnected"),
                    Err(error) => {
                        let _ = app.emit("client://tray-error", error);
                    }
                }
            });
        }
        TrayPrimaryAction::ShowWindow => show_main_window(app),
    }
    Ok(())
}

fn prepare_exit(app: &AppHandle) {
    app.state::<DesktopState>().prepare_exit();
}
fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let status = MenuItem::with_id(app, "status", "状态：未连接", false, None::<&str>)?;
    let primary = MenuItem::with_id(app, "primary", "连接", true, None::<&str>)?;
    let show = MenuItem::with_id(app, "show", "打开 OpenPPP2", true, None::<&str>)?;
    let exit = MenuItem::with_id(app, "exit", "退出", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&status, &primary, &show, &exit])?;

    let mut builder = TrayIconBuilder::with_id("main")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .tooltip("OpenPPP2 Client")
        .on_menu_event(|app, event| match event.id.as_ref() {
            "primary" => {
                if let Err(error) = handle_tray_primary(app) {
                    let _ = app.emit("client://tray-error", error);
                    show_main_window(app);
                }
            }
            "show" => show_main_window(app),
            "exit" => {
                prepare_exit(app);
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;

    if let Ok(mut items) = app.state::<Mutex<Option<TrayItems>>>().lock() {
        *items = Some(TrayItems { status, primary });
    }
    Ok(())
}

pub fn run() {
    if !cfg!(windows) {
        eprintln!("OpenPPP2 Client 只支持 Windows，并需要外部 ppp.exe。");
        return;
    }
    let app = tauri::Builder::default()
        .setup(|app| {
            app.manage(Mutex::new(None::<TrayItems>)); let state = match ClientService::new(app.path().app_data_dir()?, Arc::new(TauriSink(app.handle().clone()))) {
                Ok(state) => state,
                Err(error) if error == crate::windows::ALREADY_RUNNING => {
                    // A second launch shows the running client instead of exiting silently.
                    crate::windows::activate_existing(
                        "OpenPPP2 Client",
                        "OpenPPP2 已在运行，请从任务栏托盘图标打开。\nOpenPPP2 is already running; open it from the tray icon.",
                    );
                    std::process::exit(0);
                }
                Err(error) => return Err(error.into()),
            };
            app.manage(state);
            setup_tray(app)?;
            if let Some(path) = std::env::args()
                .find_map(|arg| arg.strip_prefix("--elevated-ready=").map(PathBuf::from))
            {
                fs::write(path, b"ready")?;
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() != "main" {
                return;
            }
            if let WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<DesktopState>();
                match state.close_action() {
                    CloseAction::HideToTray => {
                        api.prevent_close();
                        let _ = window.hide();
                    }
                    CloseAction::Exit => {
                        api.prevent_close();
                        prepare_exit(window.app_handle());
                        window.app_handle().exit(0);
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            policy_load,
            policy_set_enabled,
            policy_save,
            policy_check,
            policy_explain,
            policy_init,
            policy_migrate,
            policy_status,
            policy_update,
            policy_reset_fake_ip,
            client_bootstrap,
            subscription_refresh,
            client_probe_latency,
            client_connect,
            client_disconnect,
            client_update_config,
            client_update_client_config,
            client_upsert_manual_node,
            client_delete_manual_node,
            client_update_launch_options,
            client_update_setting,
            client_toggle_favorite,
            client_save_subscription,
            client_delete_subscription,
            client_update_network,
            client_restore_proxy,
            client_retry_recovery,
            client_pick_executable,
            client_elevate,
            client_kernel_info,
            client_preview,
            client_open_data,
        ])
        .build(tauri::generate_context!())
        .expect("failed to build OpenPPP2 Client");
    app.run(|app, event| {
        if matches!(event, tauri::RunEvent::ExitRequested { .. }) {
            prepare_exit(app);
        }
    });
}
