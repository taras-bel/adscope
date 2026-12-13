//! AdScope mobile shell: Tauri commands that launch the assessment engine.

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State};

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobConfig {
    pub host: String,
    pub port: u16,
    pub ssl: bool,
    pub starttls: bool,
    pub insecure: bool,
    pub domain: String,
    pub username: String,
    pub password: String,
    pub hash: String,
    pub bind_dn: String,
    pub base_dn: String,
    pub checks: String,
    pub stale_days: i64,
    pub shares: bool,
    pub search: String,
    pub search_depth: u32,
    pub json: String,
}

#[derive(Clone, Serialize)]
pub struct LineEvent {
    pub line: String,
    pub kind: String,
}

#[derive(Default)]
pub struct JobState {
    child: Arc<Mutex<Option<Child>>>,
    running: Arc<AtomicBool>,
}

fn engine_path(app: &AppHandle) -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("ADSCOPE_BIN") {
        return Some(std::path::PathBuf::from(p));
    }
    let exe_name = if cfg!(windows) { "adscope.exe" } else { "adscope" };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for cand in [dir.join(exe_name), dir.join("resources").join(exe_name)] {
                if cand.exists() {
                    return Some(cand);
                }
            }
        }
    }
    if let Ok(res) = app.path().resource_dir() {
        let cand = res.join(exe_name);
        if cand.exists() {
            return Some(cand);
        }
    }
    None
}

fn build_args(cfg: &JobConfig) -> Vec<String> {
    let mut a = vec!["-H".into(), cfg.host.clone()];
    if cfg.port > 0 {
        a.push("--port".into());
        a.push(cfg.port.to_string());
    }
    if cfg.ssl {
        a.push("--ssl".into());
    }
    if cfg.starttls {
        a.push("--starttls".into());
    }
    if cfg.insecure {
        a.push("--insecure".into());
    }
    if !cfg.domain.is_empty() {
        a.push("-d".into());
        a.push(cfg.domain.clone());
    }
    if !cfg.username.is_empty() {
        a.push("-u".into());
        a.push(cfg.username.clone());
    }
    if !cfg.password.is_empty() {
        a.push("-p".into());
        a.push(cfg.password.clone());
    }
    if !cfg.hash.is_empty() {
        a.push("--hash".into());
        a.push(cfg.hash.clone());
    }
    if !cfg.bind_dn.is_empty() {
        a.push("--bind-dn".into());
        a.push(cfg.bind_dn.clone());
    }
    if !cfg.base_dn.is_empty() {
        a.push("--base-dn".into());
        a.push(cfg.base_dn.clone());
    }
    if !cfg.checks.is_empty() {
        a.push("--checks".into());
        a.push(cfg.checks.clone());
    }
    if cfg.stale_days != 180 {
        a.push("--stale-days".into());
        a.push(cfg.stale_days.to_string());
    }
    if cfg.shares {
        a.push("--shares".into());
    }
    if !cfg.search.is_empty() {
        a.push("--search".into());
        a.push(cfg.search.clone());
        a.push("--search-depth".into());
        a.push(cfg.search_depth.to_string());
    }
    if !cfg.json.is_empty() {
        a.push("--json".into());
        a.push(cfg.json.clone());
    }
    a
}

fn spawn_engine(app: &AppHandle, cfg: &JobConfig) -> Result<Child, String> {
    let bin = engine_path(app)
        .ok_or_else(|| "AdScope engine binary not found (set ADSCOPE_BIN or bundle it)".to_string())?;
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Command::new(&bin)
        .args(build_args(cfg))
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", bin.display()))
}

fn spawn_reader<R: std::io::Read + Send + 'static>(app: AppHandle, stream: R, kind: &'static str) {
    std::thread::spawn(move || {
        let reader = BufReader::new(stream);
        for line in reader.lines().map_while(Result::ok) {
            let _ = app.emit("job-line", LineEvent { line, kind: kind.to_string() });
        }
    });
}

#[tauri::command]
async fn start_job(app: AppHandle, state: State<'_, JobState>, cfg: JobConfig) -> Result<(), String> {
    if state.running.swap(true, Ordering::SeqCst) {
        return Err("a job is already running".to_string());
    }
    let mut child = match spawn_engine(&app, &cfg) {
        Ok(c) => c,
        Err(e) => {
            state.running.store(false, Ordering::SeqCst);
            return Err(e);
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let child_slot = state.child.clone();
    if let Ok(mut slot) = child_slot.lock() {
        *slot = Some(child);
    }
    if let Some(out) = stdout {
        spawn_reader(app.clone(), out, "out");
    }
    if let Some(err) = stderr {
        spawn_reader(app.clone(), err, "err");
    }

    let running = state.running.clone();
    let waiter_slot = state.child.clone();
    let app2 = app.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_millis(200));
        let mut guard = match waiter_slot.lock() {
            Ok(g) => g,
            Err(_) => break,
        };
        match guard.as_mut() {
            Some(c) => match c.try_wait() {
                Ok(Some(status)) => {
                    *guard = None;
                    running.store(false, Ordering::SeqCst);
                    let msg = if status.success() {
                        String::new()
                    } else {
                        format!("exit code {:?}", status.code())
                    };
                    let _ = app2.emit("job-finished", msg);
                    break;
                }
                Ok(None) => {}
                Err(_) => {
                    *guard = None;
                    running.store(false, Ordering::SeqCst);
                    break;
                }
            },
            None => break,
        }
    });
    Ok(())
}

#[tauri::command]
fn stop_job(state: State<'_, JobState>) -> Result<(), String> {
    if let Ok(mut guard) = state.child.lock() {
        if let Some(child) = guard.as_mut() {
            let _ = child.kill();
        }
    }
    Ok(())
}

#[tauri::command]
fn export_log(app: AppHandle, text: String) -> Result<String, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = dir.join(format!("adscope-log-{}.txt", ts));
    std::fs::write(&path, text).map_err(|e| e.to_string())?;
    Ok(path.display().to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let result = tauri::Builder::default()
        .manage(JobState::default())
        .invoke_handler(tauri::generate_handler![start_job, stop_job, export_log])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("adscope-mobile: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> JobConfig {
        JobConfig {
            host: "dc01.corp.local".into(),
            port: 389,
            ssl: false,
            starttls: false,
            insecure: false,
            domain: "corp.local".into(),
            username: "alice".into(),
            password: "Passw0rd!".into(),
            hash: String::new(),
            bind_dn: String::new(),
            base_dn: "DC=CORP,DC=LOCAL".into(),
            checks: "kerberoast,asrep".into(),
            stale_days: 180,
            shares: true,
            search: "password,secret".into(),
            search_depth: 2,
            json: "adscope.json".into(),
        }
    }

    #[test]
    fn args_reflect_options() {
        assert_eq!(
            build_args(&base()).join(" "),
            "-H dc01.corp.local --port 389 -d corp.local -u alice -p Passw0rd! --base-dn DC=CORP,DC=LOCAL --checks kerberoast,asrep --shares --search password,secret --search-depth 2 --json adscope.json"
        );
    }

    #[test]
    fn tls_and_stale_days() {
        let mut cfg = base();
        cfg.ssl = true;
        cfg.insecure = true;
        cfg.port = 636;
        cfg.stale_days = 90;
        cfg.shares = false;
        cfg.search = String::new();
        let a = build_args(&cfg).join(" ");
        assert!(a.contains("--ssl"));
        assert!(a.contains("--insecure"));
        assert!(a.contains("--stale-days 90"));
        assert!(!a.contains("--shares"));
        assert!(!a.contains("--search"));
    }
}
