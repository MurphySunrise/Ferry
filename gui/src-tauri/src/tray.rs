//! Menu-bar icon. Its switches act on the core directly, so they work while
//! the window is hidden.

use std::sync::Mutex;

use serde_json::{json, Value};
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager, Wry};

use crate::core::{Core, SLOW};

const MODES: [(&str, &str); 3] = [("rule", "规则"), ("global", "全局"), ("direct", "直连")];

#[derive(Clone, PartialEq, Default)]
struct Shown {
    reachable: bool,
    sys_proxy: bool,
    tun: bool,
    mode: String,
}

pub struct Tray {
    sys_proxy: CheckMenuItem<Wry>,
    tun: CheckMenuItem<Wry>,
    modes: Vec<CheckMenuItem<Wry>>,
    shown: Mutex<Shown>,
}

pub fn build(app: &AppHandle) -> tauri::Result<Tray> {
    let show = MenuItem::with_id(app, "show", "显示主窗口", true, None::<&str>)?;
    let sys_proxy = CheckMenuItem::with_id(app, "sysproxy", "系统代理", false, false, None::<&str>)?;
    let tun = CheckMenuItem::with_id(app, "tun", "TUN 模式", false, false, None::<&str>)?;
    let mut modes = Vec::new();
    for (id, label) in MODES {
        modes.push(CheckMenuItem::with_id(app, format!("mode-{id}"), label, false, false, None::<&str>)?);
    }
    let mode_menu = Submenu::with_items(app, "代理模式", true, &[&modes[0], &modes[1], &modes[2]])?;
    let quit = MenuItem::with_id(app, "quit", "退出 Ferry", true, None::<&str>)?;
    let menu = Menu::with_items(
        app,
        &[
            &show,
            &PredefinedMenuItem::separator(app)?,
            &sys_proxy,
            &tun,
            &mode_menu,
            &PredefinedMenuItem::separator(app)?,
            &quit,
        ],
    )?;

    let icon = tauri::image::Image::from_bytes(include_bytes!("../icons/tray.png"))?;
    TrayIconBuilder::with_id("main")
        .icon_templated(icon)
        .tooltip("Ferry")
        .menu(&menu)
        .show_menu_on_left_click(true)
        .on_menu_event(|app, event| on_menu(app, event.id().as_ref()))
        .build(app)?;

    Ok(Tray { sys_proxy, tun, modes, shown: Mutex::new(Shown::default()) })
}

fn on_menu(app: &AppHandle, id: &str) {
    match id {
        "show" => crate::show_main(app),
        "quit" => {
            app.state::<Core>().stop_child();
            app.exit(0);
        }
        "sysproxy" | "tun" => {
            let shown = app.state::<Tray>().shown.lock().unwrap().clone();
            let (path, enable) = if id == "tun" {
                ("/ferry/tun", !shown.tun)
            } else {
                ("/ferry/sysproxy", !shown.sys_proxy)
            };
            send(app, "PUT", path, json!({ "enable": enable }));
        }
        other => {
            if let Some(mode) = other.strip_prefix("mode-") {
                send(app, "PATCH", "/configs", json!({ "mode": mode }));
            }
        }
    }
}

/// Sends one command to the core off the main thread, then redraws the menu
/// from the core's actual state and tells the window to refresh.
fn send(app: &AppHandle, method: &'static str, path: &'static str, body: Value) {
    let app = app.clone();
    std::thread::spawn(move || {
        let failure = match app.state::<Core>().http(method, path, Some(&body.to_string()), SLOW) {
            Ok((status, _)) if status < 300 => None,
            Ok((_, text)) => Some(
                serde_json::from_str::<Value>(&text)
                    .ok()
                    .and_then(|v| v["message"].as_str().map(String::from))
                    .unwrap_or_else(|| "操作失败".into()),
            ),
            Err(_) => Some("无法连接内核".into()),
        };
        let _ = refresh(&app, true);
        let _ = app.emit("ferry://changed", ());
        if let Some(message) = failure {
            crate::notify(&app, message);
        }
    });
}

/// Reads the core's state and updates the check marks. `force` redraws even
/// when nothing changed, which undoes the check mark macOS flips on click.
/// Returns whether the core answered.
pub fn refresh(app: &AppHandle, force: bool) -> bool {
    let core = app.state::<Core>();
    let tray = app.state::<Tray>();
    let get = |path: &str| -> Option<Value> {
        let (status, body) = core.http("GET", path, None, std::time::Duration::from_secs(2)).ok()?;
        if status != 200 {
            return None;
        }
        serde_json::from_str(&body).ok()
    };
    let status = get("/ferry/status");
    core.note_status(status.as_ref().map(|s| {
        (s["sysProxy"].as_bool().unwrap_or(false), s["mixedPort"].as_u64().unwrap_or(0) as u16)
    }));
    let now = match (status, get("/configs")) {
        (Some(status), Some(configs)) => Shown {
            reachable: true,
            sys_proxy: status["sysProxy"].as_bool().unwrap_or(false),
            tun: status["tun"]["enabled"].as_bool().unwrap_or(false),
            mode: configs["mode"].as_str().unwrap_or("rule").to_string(),
        },
        _ => Shown::default(),
    };

    let reachable = now.reachable;
    let mut shown = tray.shown.lock().unwrap();
    if !force && *shown == now {
        return reachable;
    }
    let _ = tray.sys_proxy.set_enabled(now.reachable);
    let _ = tray.tun.set_enabled(now.reachable);
    let _ = tray.sys_proxy.set_checked(now.sys_proxy);
    let _ = tray.tun.set_checked(now.tun);
    for (item, (id, _)) in tray.modes.iter().zip(MODES) {
        let _ = item.set_enabled(now.reachable);
        let _ = item.set_checked(now.reachable && now.mode == id);
    }
    *shown = now;
    reachable
}
