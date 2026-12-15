// Трей (Windows) и меню-бар (macOS): значок gias с меню, автозапуск при входе в систему
// и слежение за службой с уведомлениями — то, что на Linux делает `gias watch`.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{App, AppHandle, Manager};
use tauri_plugin_autostart::ManagerExt as _;
use tauri_plugin_notification::NotificationExt as _;

use crate::{api, open_main};

pub fn setup(app: &mut App) -> tauri::Result<()> {
    // автозапуск при входе — включается при первом запуске, дальше как выберет пользователь
    // (Windows: «Автозагрузка» в диспетчере задач; macOS: «Объекты входа»)
    let flag = app.path().app_config_dir().ok().map(|d| d.join("autostart-set"));
    if let Some(flag) = flag {
        if !flag.exists() {
            let _ = app.autolaunch().enable();
            let _ = std::fs::create_dir_all(flag.parent().unwrap_or(&flag));
            let _ = std::fs::write(&flag, b"1");
        }
    }

    let status = MenuItem::with_id(app, "status", "gias: проверяю…", false, None::<&str>)?;
    let open = MenuItem::with_id(app, "open", "Открыть gias", true, None::<&str>)?;
    let toggle = MenuItem::with_id(app, "toggle", "Выключить VPN", false, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Выйти из окна gias", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&status, &sep, &open, &toggle, &PredefinedMenuItem::separator(app)?, &quit])?;

    let mut tb = TrayIconBuilder::with_id("gias")
        .tooltip("gias")
        .menu(&menu)
        .show_menu_on_left_click(cfg!(target_os = "macos")) // Windows: левый щелчок открывает окно
        .on_menu_event(|app, e| match e.id().as_ref() {
            "open" => open_main(app),
            "toggle" => {
                let app = app.clone();
                std::thread::spawn(move || toggle_vpn(&app));
            }
            "quit" => app.exit(0), // служба и VPN продолжают работать
            _ => {}
        })
        .on_tray_icon_event(|t, e| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                if !cfg!(target_os = "macos") {
                    open_main(t.app_handle());
                }
            }
        });
    if let Some(icon) = app.default_window_icon().cloned() {
        tb = tb.icon(icon);
    }
    tb.build(app)?;

    let handle = app.handle().clone();
    std::thread::spawn(move || watch(handle, status, toggle));
    Ok(())
}

fn toggle_vpn(app: &AppHandle) {
    let off = api("GET", "/api/status", None).map(|s| s["vpn_off"].as_bool().unwrap_or(false));
    let action = match off {
        Ok(true) => "vpn_on",
        Ok(false) => "vpn_off",
        Err(e) => return notify(app, "gias", &e),
    };
    match api("POST", "/api/action", Some(serde_json::json!({ "action": action }))) {
        Ok(_) if action == "vpn_on" => notify(app, "VPN включён", "Трафик снова идёт через туннель"),
        Ok(_) => notify(app, "VPN выключен", "Трафик идёт напрямую, с вашим настоящим IP. Включить — в меню gias"),
        Err(e) => notify(app, "gias", &e),
    }
}

fn notify(app: &AppHandle, title: &str, body: &str) {
    let _ = app.notification().builder().title(title).body(body).show();
}

/// Слежение за службой: раз в 15 секунд — состояние, раз в 3 — события; уведомление, когда что-то сломалось
/// или починилось. Первая проверка ничего не сообщает о старом — только запоминает.
fn watch(app: AppHandle, status: MenuItem<tauri::Wry>, toggle: MenuItem<tauri::Wry>) {
    let mut first = true;
    let mut svc_down = false;
    let mut sb_down = false;
    let mut down: HashSet<String> = HashSet::new();
    let mut event_seen: i64 = 0;
    let mut alert_seen: i64 = 0;
    // события — каждые 3 секунды (уведомление не должно отставать от окна), полное состояние — раз в 15
    let mut last_full: Option<Instant> = None;
    loop {
        if last_full.is_some_and(|t| t.elapsed() < Duration::from_secs(15)) {
            if let Ok(r) = api("GET", "/api/events", None) {
                show_events(&app, &r["events"], &mut event_seen, false);
            }
            std::thread::sleep(Duration::from_secs(3));
            continue;
        }
        last_full = Some(Instant::now());
        match api("GET", "/api/status", None) {
            Err(e) => {
                if !svc_down && !first {
                    notify(&app, "gias не отвечает", "Служба gias не работает — интернет может быть закрыт kill switch'ем");
                }
                svc_down = true;
                let _ = status.set_text(if e.contains("ключ") || e.contains("Ключ") { "gias: нет ключа доступа" } else { "gias: служба не отвечает" });
                let _ = toggle.set_enabled(false);
                set_tooltip(&app, "gias — служба не отвечает");
            }
            Ok(s) => {
                if svc_down && !first {
                    notify(&app, "gias снова работает", "Служба отвечает");
                }
                svc_down = false;
                let off = s["vpn_off"].as_bool().unwrap_or(false);
                let sb = s["services"]["sing-box"]["active"].as_str() == Some("active");
                let ks = s["services"]["killswitch"]["active"].as_str() == Some("active");
                let subscribed = s["subscribed"].as_bool().unwrap_or(true);

                let (line, tip) = if !subscribed {
                    ("gias: задайте подписку", "gias — нет подписки")
                } else if off {
                    ("gias: VPN выключен", "gias — VPN выключен")
                } else if sb && ks {
                    ("gias: под защитой", "gias — под защитой")
                } else if sb {
                    ("gias: VPN без kill switch", "gias — без kill switch")
                } else {
                    ("gias: sing-box не работает", "gias — sing-box не работает")
                };
                let _ = status.set_text(line);
                set_tooltip(&app, tip);
                let _ = toggle.set_text(if off { "Включить VPN" } else { "Выключить VPN" });
                let _ = toggle.set_enabled(subscribed);

                // sing-box упал / поднялся (выключенный VPN — не тревога)
                let up = sb || off || !subscribed;
                if !first {
                    if !up && !sb_down {
                        notify(&app, "sing-box не работает", "Интернет закрыт kill switch'ем до перезапуска — служба поднимет его сама");
                    } else if up && sb_down {
                        notify(&app, "sing-box снова работает", "VPN восстановлен");
                    }
                }
                sb_down = !up;

                // группы без связи
                let now: HashSet<String> =
                    s["down"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(String::from)).collect();
                if !first {
                    for g in s["groups"].as_array().into_iter().flatten() {
                        let tag = g["tag"].as_str().unwrap_or_default().to_string();
                        let svcs: Vec<&str> = g["services"].as_array().into_iter().flatten().filter_map(|v| v.as_str()).collect();
                        if now.contains(&tag) && !down.contains(&tag) {
                            notify(&app, &format!("{tag}: нет связи"), &format!("Не работают: {}", svcs.join(", ")));
                        } else if !now.contains(&tag) && down.contains(&tag) {
                            notify(&app, &format!("{tag}: восстановлено"), &svcs.join(", "));
                        }
                    }
                }
                down = now;

                // события сторожа службы: карантин и замена сервера, срочное обновление подписки
                show_events(&app, &s["events"], &mut event_seen, first);

                // тревога: sing-box не запускается с конфигом
                if let Ok(r) = api("GET", "/api/recovery", None) {
                    let ts = r["alert"]["ts"].as_i64().unwrap_or(0);
                    if ts != 0 && ts != alert_seen {
                        if !first {
                            let text = r["alert"]["text"].as_str().unwrap_or("");
                            notify(&app, "sing-box не запускается", &format!("{text} — откройте gias → «Нет сети?»"));
                        }
                        alert_seen = ts;
                    }
                }
            }
        }
        first = false;
        std::thread::sleep(Duration::from_secs(3));
    }
}

/// Уведомить о новых событиях сторожа (first — при запуске только запомнить, не показывать).
fn show_events(app: &AppHandle, list: &serde_json::Value, seen: &mut i64, first: bool) {
    for e in list.as_array().into_iter().flatten() {
        let ts = e["ts"].as_i64().unwrap_or(0);
        if ts > *seen {
            if !first {
                notify(app, e["title"].as_str().unwrap_or("gias"), e["text"].as_str().unwrap_or(""));
            }
            *seen = ts;
        }
    }
}

fn set_tooltip(app: &AppHandle, tip: &str) {
    if let Some(t) = app.tray_by_id("gias") {
        let _ = t.set_tooltip(Some(tip));
    }
}
