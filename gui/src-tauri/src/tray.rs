//! Menu-bar icon. Its switches act on the core directly, so they work while
//! the window is hidden.
//!
//! A check mark means the feature is observed running (the core's `features`
//! state is running, effective or partly failing), never just that its switch
//! is on: a switch that is on while the feature failed or waits shows no
//! check mark, and says so in the item's text. Clicking acts on the switch.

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
    sys_proxy: Feature,
    tun: Feature,
    mode: String,
}

/// One feature as the core reports it under `features` in `/ferry/status`.
#[derive(Clone, PartialEq, Default)]
struct Feature {
    /// The switch: what was asked for.
    configured: bool,
    /// What was observed; `None` from a core that does not report it.
    state: Option<String>,
}

impl Feature {
    fn read(status: &Value, key: &str, fallback_switch: bool) -> Feature {
        let f = &status["features"][key];
        match f["state"].as_str() {
            Some(state) => Feature { configured: f["configured"].as_bool().unwrap_or(false), state: Some(state.to_string()) },
            None => Feature { configured: fallback_switch, state: None },
        }
    }

    /// Checked only while it is observed running.
    fn checked(&self) -> bool {
        matches!(self.state.as_deref(), Some("running" | "effective" | "degraded"))
    }

    fn label(&self, name: &str) -> String {
        let note = match (self.state.as_deref(), self.configured) {
            (Some("running"), _) => "（正在运行，尚未确认）",
            (Some("degraded"), _) => "（部分失效）",
            (Some("failed"), _) => "（启动失败，点按关闭）",
            (Some("recovering"), _) => "（等待恢复，点按关闭）",
            (Some("off"), true) => "（已配置，未运行）",
            // An older core: only the switch is known, so nothing is claimed.
            (None, true) => "（开关已打开，实际状态未知）",
            _ => "",
        };
        format!("{name}{note}")
    }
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
            // The click acts on the switch, whatever the state shown.
            let (path, enable) = if id == "tun" {
                ("/ferry/tun", !shown.tun.configured)
            } else {
                ("/ferry/sysproxy", !shown.sys_proxy.configured)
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
            sys_proxy: Feature::read(&status, "sysProxy", status["sysProxy"].as_bool().unwrap_or(false)),
            tun: Feature::read(&status, "tun", status["tun"]["enabled"].as_bool().unwrap_or(false)),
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
    let _ = tray.sys_proxy.set_checked(now.sys_proxy.checked());
    let _ = tray.tun.set_checked(now.tun.checked());
    let _ = tray.sys_proxy.set_text(now.sys_proxy.label("系统代理"));
    let _ = tray.tun.set_text(now.tun.label("TUN 模式"));
    for (item, (id, _)) in tray.modes.iter().zip(MODES) {
        let _ = item.set_enabled(now.reachable);
        let _ = item.set_checked(now.reachable && now.mode == id);
    }
    *shown = now;
    reachable
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 14.5: the check mark follows the observed state, not the switch.
    #[test]
    fn check_marks_follow_the_observed_state() {
        let status = |configured: bool, state: &str| json!({ "features": { "tun": { "configured": configured, "state": state } } });
        let tun = |configured, state| Feature::read(&status(configured, state), "tun", false);
        for state in ["running", "effective", "degraded"] {
            assert!(tun(true, state).checked(), "{state}");
        }
        for state in ["failed", "recovering", "off"] {
            assert!(!tun(true, state).checked(), "{state}: switched on, not running");
        }
        assert_eq!(tun(true, "failed").label("TUN 模式"), "TUN 模式（启动失败，点按关闭）");
        assert_eq!(tun(true, "effective").label("TUN 模式"), "TUN 模式");
        assert_eq!(tun(false, "off").label("TUN 模式"), "TUN 模式");
        // A core without `features`: the switch is known, the state is not.
        let old = Feature::read(&json!({ "tun": { "enabled": true } }), "tun", true);
        assert!(!old.checked());
        assert!(old.configured);
        assert!(old.label("TUN 模式").contains("实际状态未知"));
    }
}
