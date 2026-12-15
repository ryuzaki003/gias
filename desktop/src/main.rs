// gias-app — окно gias. Само ничего не делает с сетью: показывает страницу службы gias
// (http://127.0.0.1:7777). Ключ доступа не попадает ни в адрес, ни в аргументы процессов:
// окно обменивает его на одноразовый код (60 секунд), а страница — код на сессию.
//
// Windows и macOS: окно живёт в трее (меню-баре), запускается при входе в систему, следит
// за службой и показывает уведомления. На Linux это делает `gias watch` (служба пользователя).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(not(target_os = "linux"))]
mod tray;

use std::path::PathBuf;
use std::time::Duration;
use tauri::webview::PageLoadEvent;
use tauri::window::Color;
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};

pub const SERVICE: &str = "http://127.0.0.1:7777";

fn token_path() -> Option<PathBuf> {
    // как у службы: Linux ~/.config, macOS ~/Library/Application Support, Windows %AppData%
    dirs::config_dir().map(|d| d.join("gias").join("token"))
}

/// Как выдать ключ доступа на этой системе (для сообщений).
fn token_hint() -> &'static str {
    if cfg!(target_os = "linux") {
        "Выполните: sudo gias token --install-for $USER"
    } else {
        "Нажмите «Установить службу» — gias выдаст ключ заново."
    }
}

pub fn read_token() -> Result<String, String> {
    let path = token_path().ok_or("не найдена папка настроек пользователя")?;
    std::fs::read_to_string(&path)
        .map(|t| t.trim().to_string())
        .map_err(|_| format!("Нет ключа доступа ({}). {}", path.display(), token_hint()))
}

pub fn agent() -> ureq::Agent {
    // без системного прокси: служба на этом же компьютере
    ureq::AgentBuilder::new().timeout(Duration::from_secs(10)).build()
}

/// Запрос к API службы с ключом доступа.
pub fn api(method: &str, path: &str, body: Option<serde_json::Value>) -> Result<serde_json::Value, String> {
    let token = read_token()?;
    let req = agent()
        .request(method, &format!("{SERVICE}{path}"))
        .set("Authorization", &format!("Bearer {token}"))
        .set("Content-Type", "application/json");
    let resp = match body {
        Some(b) => req.send_string(&b.to_string()),
        None => req.call(),
    };
    resp.map_err(|e| match e {
        ureq::Error::Status(401, _) => format!("Ключ доступа не подходит. {}", token_hint()),
        ureq::Error::Status(_, r) => r
            .into_json::<serde_json::Value>()
            .ok()
            .and_then(|j| j["error"].as_str().map(String::from))
            .unwrap_or_else(|| "Служба ответила ошибкой.".into()),
        _ => "Служба gias не отвечает.".to_string(),
    })?
    .into_json()
    .map_err(|e| format!("Служба ответила непонятно: {e}"))
}

fn nonce() -> Result<String, String> {
    api("POST", "/api/nonce", Some(serde_json::json!({})))?["nonce"]
        .as_str()
        .map(String::from)
        .ok_or_else(|| "Служба не выдала одноразовый код.".to_string())
}

/// Программа службы рядом с окном: на Windows и macOS установщик кладёт её туда (sidecar).
fn service_exe() -> Option<PathBuf> {
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let p = dir.join(if cfg!(windows) { "gias.exe" } else { "gias" });
    p.exists().then_some(p)
}

/// Версия как числа: "0.10.2" → [0, 10, 2]; None, если это не номер версии (например, "dev").
fn parse_version(v: &str) -> Option<Vec<u64>> {
    v.trim().trim_start_matches('v').split('.').map(|p| p.parse().ok()).collect()
}

/// macOS: служба работает своей копией программы, и замена gias.app её не обновляет.
/// Если служба старше окна — вернуть (версия службы, версия окна), чтобы предложить обновить её.
/// Новее окна службу не трогаем: переустановка из старого gias.app откатила бы её.
fn outdated_service(app: &AppHandle) -> Option<(String, String)> {
    if !cfg!(target_os = "macos") || service_exe().is_none() {
        return None;
    }
    let st = api("GET", "/api/status", None).ok()?;
    let svc = st["version"]["gias"].as_str()?.to_string();
    let mine = app.package_info().version.to_string();
    (parse_version(&svc)? < parse_version(&mine)?).then_some((svc, mine))
}

/// Что показать в окне: страницу службы (по одноразовому коду) или свою страницу —
/// с ошибкой связи или с предложением обновить службу.
enum Page {
    Service(String),
    Error(String),
    Outdated(String, String),
}

fn target(app: &AppHandle) -> Page {
    if let Some((svc, mine)) = outdated_service(app) {
        return Page::Outdated(svc, mine);
    }
    match nonce() {
        Ok(n) => Page::Service(n),
        Err(e) => Page::Error(e),
    }
}

fn page_script(p: &Page) -> String {
    let (error, outdated) = match p {
        Page::Error(e) => (Some(e.as_str()), None),
        Page::Outdated(svc, mine) => (None, Some(serde_json::json!({ "service": svc, "app": mine }))),
        Page::Service(_) => (None, None),
    };
    let info = serde_json::json!({
        "error": error,
        "outdated": outdated,
        "os": std::env::consts::OS,
        "canInstall": cfg!(not(target_os = "linux")) && service_exe().is_some(),
    });
    format!("window.GIAS = {info};")
}

/// Показать окно; если его ещё нет — создать.
pub fn open_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    let page = target(app);
    let url = match &page {
        Page::Service(n) => WebviewUrl::External(format!("{SERVICE}/#nonce={n}").parse().expect("адрес службы")),
        _ => WebviewUrl::App("index.html".into()),
    };
    let mut b = WebviewWindowBuilder::new(app, "main", url).initialization_script(page_script(&page));
    if let Some(icon) = app.default_window_icon().cloned() {
        match b.icon(icon) {
            Ok(nb) => b = nb, // эмблема gias в заголовке и на панели задач
            Err(_) => return,
        }
    }
    let _ = b
        // без мелькания: окно скрыто и чёрное, пока страница не загрузится
        .visible(false)
        .background_color(Color(0, 0, 0, 255))
        .on_page_load(|w, p| {
            if p.event() == PageLoadEvent::Finished {
                let _ = w.show();
                let _ = w.set_focus();
            }
        })
        .title("gias")
        .inner_size(1240.0, 860.0)
        .min_inner_size(900.0, 600.0)
        .build();
}

// ---------------------------------------------------------------- команды страницы ошибки

/// «Попробовать снова»: заново получить код и открыть страницу службы.
#[tauri::command]
fn retry(app: AppHandle) -> Result<(), String> {
    let n = nonce()?;
    let w = app.get_webview_window("main").ok_or("нет окна")?;
    w.navigate(format!("{SERVICE}/#nonce={n}").parse().map_err(|e| format!("{e}"))?)
        .map_err(|e| e.to_string())
}

/// «Установить службу»: с правами администратора (система спросит пароль или подтверждение)
/// поставить или обновить службу gias и выдать этому пользователю ключ доступа.
#[tauri::command]
async fn install_service() -> Result<(), String> {
    let exe = service_exe().ok_or("Рядом с окном нет программы службы gias — переустановите gias.")?;
    let user = std::env::var(if cfg!(windows) { "USERNAME" } else { "USER" })
        .map_err(|_| "Не удалось узнать имя пользователя".to_string())?;
    elevated_install(&exe, &user)?;
    // служба поднимается за пару секунд
    for _ in 0..40 {
        if nonce().is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err("Служба установлена, но пока не отвечает. Подождите минуту и нажмите «Попробовать снова».".into())
}

#[cfg(target_os = "macos")]
fn elevated_install(exe: &std::path::Path, user: &str) -> Result<(), String> {
    let lit = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
    let script = format!(
        "do shell script quoted form of {} & \" service install --user \" & quoted form of {} with administrator privileges with prompt \"gias устанавливает или обновляет службу VPN\"",
        lit(&exe.to_string_lossy()),
        lit(user)
    );
    let out = std::process::Command::new("osascript").arg("-e").arg(script).output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        let e = String::from_utf8_lossy(&out.stderr);
        Err(if e.contains("-128") { "Установка отменена.".into() } else { format!("Служба не установилась: {}", e.trim()) })
    }
}

#[cfg(windows)]
fn elevated_install(exe: &std::path::Path, user: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let q = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let ps = format!(
        "$p = Start-Process -FilePath {} -ArgumentList 'service','install','--user',{} -Verb RunAs -Wait -WindowStyle Hidden -PassThru; exit $p.ExitCode",
        q(&exe.to_string_lossy()),
        q(&format!("\"{user}\""))
    );
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        let e = String::from_utf8_lossy(&out.stderr);
        Err(if e.contains("canceled") || e.contains("отменен") {
            "Установка отменена.".into()
        } else {
            format!("Служба не установилась: {}", e.trim())
        })
    }
}

#[cfg(target_os = "linux")]
fn elevated_install(_: &std::path::Path, _: &str) -> Result<(), String> {
    Err("На Linux службу ставит установщик: sudo dist/linux/install.sh".into())
}

fn main() {
    let builder = tauri::Builder::default()
        // второй запуск (ярлык, автозапуск) — показать уже работающее окно
        .plugin(tauri_plugin_single_instance::init(|app, _, _| open_main(app)));
    #[cfg(not(target_os = "linux"))]
    let builder = builder.plugin(tauri_plugin_notification::init()).plugin(tauri_plugin_autostart::init(
        tauri_plugin_autostart::MacosLauncher::LaunchAgent,
        Some(vec!["--hidden"]),
    ));

    let app = builder
        .invoke_handler(tauri::generate_handler![retry, install_service])
        .setup(|app| {
            let hidden = std::env::args().any(|a| a == "--hidden");
            #[cfg(not(target_os = "linux"))]
            tray::setup(app)?;
            if !hidden {
                open_main(app.handle());
            }
            Ok(())
        })
        .on_window_event(|_w, _e| {
            // Windows, macOS: закрытие окна прячет его в трей — слежение и уведомления продолжаются
            #[cfg(not(target_os = "linux"))]
            if let tauri::WindowEvent::CloseRequested { api, .. } = _e {
                api.prevent_close();
                let _ = _w.hide();
            }
        })
        .build(tauri::generate_context!())
        .expect("gias: окно не запустилось");

    app.run(|_app, _ev| {
        // macOS: щелчок по значку в Dock, когда окно спрятано
        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Reopen { .. } = _ev {
            open_main(_app);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::parse_version as v;

    #[test]
    fn versions() {
        assert!(v("0.1.0") < v("0.2.0"));
        assert!(v("0.9.0") < v("0.10.0")); // числами, а не строками
        assert!(v("0.2.0") == v("v0.2.0"));
        assert!(v("0.2.1") > v("0.2.0"));
        assert_eq!(v("dev"), None); // самосборная служба — не сравниваем
    }
}
