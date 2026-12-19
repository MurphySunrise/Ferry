// Ferry's desktop shell: a window onto the core's HTTP API, a menu-bar icon,
// and the little bit of process management the web page cannot do itself.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod core;
mod tray;

use std::path::PathBuf;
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
        core_path: core.binary().map(|p| p.to_string_lossy().into_owned()),
        data_dir: core.data_dir.to_string_lossy().into_owned(),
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
    tray::refresh(&app, true);
    result
}

#[tauri::command(async)]
fn uninstall_service(app: AppHandle, core: State<'_, Core>) -> Result<(), String> {
    let result = core.service(false);
    tray::refresh(&app, true);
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

pub fn show_main(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        let _ = app.emit("ferry://visible", true);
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
            autostart_get,
            autostart_set
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            let data_dir = match std::env::var_os("FERRY_DATA_DIR") {
                Some(dir) => PathBuf::from(dir),
                None => app.path().data_dir()?.join("Ferry"),
            };
            app.manage(Core::new(data_dir, app.path().resource_dir().ok()));
            app.manage(tray::build(&handle)?);

            // Keeps a core running and the tray's check marks current.
            let watcher = handle.clone();
            std::thread::spawn(move || loop {
                watcher.state::<Core>().ensure();
                tray::refresh(&watcher, false);
                std::thread::sleep(Duration::from_secs(3));
            });

            if !start_hidden {
                show_main(&handle);
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the window only hides it; the app lives on in the menu bar.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
                let _ = window.emit("ferry://visible", false);
            }
        })
        .build(tauri::generate_context!())
        .expect("failed to start Ferry");

    app.run(|app, event| match event {
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => show_main(app),
        RunEvent::Exit => app.state::<Core>().stop_child(),
        _ => {}
    });
}
