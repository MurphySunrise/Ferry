// Ferry's desktop shell: a window onto the core's HTTP API, a menu-bar icon,
// and the little bit of process management the web page cannot do itself.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod core;
mod tray;

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WindowEvent};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt};

use crate::core::Core;

#[derive(Serialize)]
struct ApiInfo {
    base: String,
    secret: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CoreState {
    /// Something answers on the API port.
    running: bool,
    /// The answering core is a child of this app (as opposed to the service).
    spawned: bool,
    service_present: bool,
    transfer_pending: bool,
    core_path: Option<String>,
    data_dir: String,
    error: Option<String>,
}

#[tauri::command]
fn api_info(core: State<'_, Core>) -> ApiInfo {
    ApiInfo { base: format!("http://{}", core.api), secret: core.secret() }
}

#[tauri::command(async)]
fn core_state(core: State<'_, Core>) -> CoreState {
    CoreState {
        running: core.answering(),
        spawned: core.spawned(),
        service_present: core.service_present(),
        transfer_pending: core.transfer_pending(),
        core_path: core.binary().map(|p| p.to_string_lossy().into_owned()),
        data_dir: core.active_dir().to_string_lossy().into_owned(),
        error: core.error(),
    }
}

#[tauri::command(async)]
fn retry_core(core: State<'_, Core>) {
    core.retry();
}

#[tauri::command(async)]
fn install_service(app: AppHandle, core: State<'_, Core>) -> Result<(), String> {
    let result = core.service(true);
    let _ = tray::refresh(&app, true);
    result
}

#[tauri::command(async)]
fn resume_transfer(core: State<'_, Core>) -> Result<(), String> {
    core.resume_transfer()
}

#[tauri::command(async)]
fn uninstall_service(app: AppHandle, core: State<'_, Core>) -> Result<(), String> {
    let result = core.service(false);
    let _ = tray::refresh(&app, true);
    result
}

#[tauri::command]
fn autostart_get(app: AppHandle) -> Result<bool, String> {
    app.autolaunch().is_enabled().map_err(|e| e.to_string())
}

#[tauri::command]
fn autostart_set(app: AppHandle, enable: bool) -> Result<(), String> {
    let manager = app.autolaunch();
    if enable { manager.enable() } else { manager.disable() }.map_err(|e| e.to_string())
}

/// A message waiting for a window to show it in.
#[derive(Default)]
struct PendingNotice(Mutex<Option<String>>);

/// Called by the page when it has loaded.
#[tauri::command]
fn take_notice(pending: State<'_, PendingNotice>) -> Option<String> {
    pending.0.lock().unwrap().take()
}

/// Shows the main window. The window does not exist while the app sits in the
/// menu bar: closing it destroys the web view, which is where nearly all of
/// this app's memory goes, and it is built again here when wanted.
pub fn show_main(app: &AppHandle) {
    let app = app.clone();
    let on_main = app.clone();
    let _ = on_main.run_on_main_thread(move || {
        #[cfg(target_os = "macos")]
        let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
        let window = app.get_webview_window("main").or_else(|| {
            let config = app.config().app.windows.first()?.clone();
            tauri::WebviewWindowBuilder::from_config(&app, &config)
                .and_then(|builder| builder.build())
                .map_err(|e| eprintln!("could not create the main window: {e}"))
                .ok()
        });
        if let Some(window) = window {
            let _ = window.show();
            let _ = window.unminimize();
            let _ = window.set_focus();
            let _ = app.emit("ferry://visible", true);
        }
    });
}

/// Tells the user something went wrong with an action they just took from the
/// menu bar: opens the window and shows the message there.
pub fn notify(app: &AppHandle, message: String) {
    if app.get_webview_window("main").is_some() {
        show_main(app);
        let _ = app.emit("ferry://notice", message);
    } else {
        // The page picks it up with `take_notice` once it has loaded.
        *app.state::<PendingNotice>().0.lock().unwrap() = Some(message);
        show_main(app);
    }
}

/// Like [`notify`], for things that happened on their own: shown at once if
/// the window is open, otherwise kept for when the user next opens it.
fn notify_quietly(app: &AppHandle, message: String) {
    if app.get_webview_window("main").is_some() {
        let _ = app.emit("ferry://notice", message);
    } else {
        *app.state::<PendingNotice>().0.lock().unwrap() = Some(message);
    }
}

fn main() {
    // Passed by the login item so that starting at login does not pop a window.
    let start_hidden = std::env::args().any(|a| a == "--hidden");

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show_main(app)))
        .plugin(tauri_plugin_autostart::init(MacosLauncher::LaunchAgent, Some(vec!["--hidden"])))
        .invoke_handler(tauri::generate_handler![
            api_info,
            core_state,
            retry_core,
            install_service,
            uninstall_service,
            resume_transfer,
            autostart_get,
            autostart_set,
            take_notice
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            let data_dir = match std::env::var_os("FERRY_DATA_DIR") {
                Some(dir) => PathBuf::from(dir),
                None => app.path().data_dir()?.join("Ferry"),
            };
            app.manage(Core::new(data_dir, app.path().resource_dir().ok()));
            app.manage(PendingNotice::default());
            app.manage(tray::build(&handle)?);

            // Keeps a core running, the tray's check marks current, and the
            // system proxy from pointing at a core that is no longer there.
            let watcher = handle.clone();
            // One status poll per round serves both: the tray, and telling
            // whether a core answers (no separate probe).
            std::thread::spawn(move || loop {
                let answered = tray::refresh(&watcher, false);
                watcher.state::<Core>().ensure_known(answered);
                if let Some(message) = watcher.state::<Core>().guard_system_proxy() {
                    notify_quietly(&watcher, message);
                }
                std::thread::sleep(Duration::from_secs(3));
            });

            if start_hidden {
                #[cfg(target_os = "macos")]
                app.set_activation_policy(tauri::ActivationPolicy::Accessory);
            } else {
                show_main(&handle);
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // The window is allowed to close for real. With it gone the app is
            // a menu-bar item only, so it leaves the Dock as well.
            if let WindowEvent::Destroyed = event {
                #[cfg(target_os = "macos")]
                let _ = window.app_handle().set_activation_policy(tauri::ActivationPolicy::Accessory);
                #[cfg(not(target_os = "macos"))]
                let _ = window;
            }
        })
        .build(tauri::generate_context!())
        .expect("failed to start Ferry");

    app.run(|app, event| match event {
        // Losing the last window is not a reason to quit; "退出 Ferry" in the
        // menu-bar menu is (that one arrives with an exit code).
        RunEvent::ExitRequested { code: None, api, .. } => api.prevent_exit(),
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => show_main(app),
        RunEvent::Exit => app.state::<Core>().quit(),
        _ => {}
    });
}
