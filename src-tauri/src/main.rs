#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, State, WindowEvent};
use uuid::Uuid;

const APP_VER: &str = "1.0.0";
const SOCKS_PORT: u16 = 10808;
const HTTP_PORT: u16 = 10809;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ServerItem {
    name: String,
    protocol: String,
    host: String,
    port: u16,
    is_auto: bool,
    config: Value,
    ping_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SubMeta {
    title: String,
    url: String,
    upload: u64,
    download: u64,
    total: u64,
    expire: u64,
    announce: String,
    page_url: String,
    support_url: String,
    updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedState {
    sub: Option<SubMeta>,
    servers: Vec<ServerItem>,
    selected: usize,
    mode: String, // "proxy" | "tun"
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            sub: None,
            servers: vec![],
            selected: 0,
            mode: "proxy".into(),
        }
    }
}

struct Shared {
    data: PersistedState,
    data_path: PathBuf,
    res_dir: PathBuf,
    child: Option<Child>,
    connected: bool,
    connected_since: Option<Instant>,
    logs: VecDeque<String>,
    hwid: String,
    proxy_was_set: bool,
}

fn push_log(sh: &mut Shared, msg: impl Into<String>) {
    let raw = msg.into();
    let masked = mask_secrets(&raw);
    sh.logs.push_back(masked);
    while sh.logs.len() > 220 {
        sh.logs.pop_front();
    }
}

fn mask_secrets(s: &str) -> String {
    let mut out = s.to_string();
    for key in ["password", "publicKey", "public_key", "shortId", "short_id", "auth"] {
        let needle = format!("\"{}\":", key);
        if out.contains(&needle) {
            out = format!("[masked] {}", out.chars().take(120).collect::<String>());
            break;
        }
    }
    out
}

fn save_state(sh: &Shared) {
    if let Ok(text) = serde_json::to_string_pretty(&sh.data) {
        let _ = fs::write(&sh.data_path, text);
    }
}

fn compute_hwid() -> String {
    #[cfg(target_os = "linux")]
    let raw = fs::read_to_string("/etc/machine-id").unwrap_or_default();
    #[cfg(target_os = "windows")]
    let raw = {
        let out = Command::new("reg")
            .args(["query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid"])
            .output()
            .ok();
        out.and_then(|o| String::from_utf8(o.stdout).ok()).unwrap_or_default()
    };
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let raw = String::new();

    let src = if raw.trim().is_empty() {
        Uuid::new_v4().to_string()
    } else {
        raw.trim().to_string()
    };
    let mut hasher = Sha256::new();
    hasher.update(format!("hundredone:desktop:{}", src));
    let dig = hasher.finalize();
    let hex: String = dig[..16].iter().map(|b| format!("{:02x}", b)).collect();
    format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32])
}

fn os_name() -> &'static str {
    #[cfg(target_os = "windows")]
    { "Windows" }
    #[cfg(target_os = "linux")]
    { "Linux" }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    { "Desktop" }
}

fn is_hund_url(url: &str) -> bool {
    url.starts_with("https://api.hund.work/sub/")
}

fn xray_exe_path(res_dir: &PathBuf) -> PathBuf {
    #[cfg(target_os = "windows")]
    let name = "xray.exe";
    #[cfg(not(target_os = "windows"))]
    let name = "xray";
    let p1 = res_dir.join("resources").join(name);
    if p1.exists() { return p1; }
    let p2 = res_dir.join(name);
    if p2.exists() { return p2; }
    PathBuf::from(name)
}

fn set_system_proxy(enable: bool) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let _ = Command::new("reg")
            .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", if enable { "1" } else { "0" }, "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        if enable {
            let addr = format!("127.0.0.1:{}", HTTP_PORT);
            let _ = Command::new("reg")
                .args(["add", key, "/v", "ProxyServer", "/t", "REG_SZ", "/d", &addr, "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            let _ = Command::new("reg")
                .args(["add", key, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", "localhost;127.*;10.*;192.168.*;<local>", "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }
    #[cfg(target_os = "linux")]
    {
        if enable {
            let _ = Command::new("gsettings").args(["set", "org.gnome.system.proxy", "mode", "manual"]).output();
            let _ = Command::new("gsettings").args(["set", "org.gnome.system.proxy.http", "host", "127.0.0.1"]).output();
            let _ = Command::new("gsettings").args(["set", "org.gnome.system.proxy.http", "port", &HTTP_PORT.to_string()]).output();
            let _ = Command::new("gsettings").args(["set", "org.gnome.system.proxy.https", "host", "127.0.0.1"]).output();
            let _ = Command::new("gsettings").args(["set", "org.gnome.system.proxy.https", "port", &HTTP_PORT.to_string()]).output();
            let _ = Command::new("gsettings").args(["set", "org.gnome.system.proxy.socks", "host", "127.0.0.1"]).output();
            let _ = Command::new("gsettings").args(["set", "org.gnome.system.proxy.socks", "port", &SOCKS_PORT.to_string()]).output();
        } else {
            let _ = Command::new("gsettings").args(["set", "org.gnome.system.proxy", "mode", "none"]).output();
        }
    }
}

fn stop_core(sh: &mut Shared) {
    if let Some(mut c) = sh.child.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    if sh.proxy_was_set {
        set_system_proxy(false);
        sh.proxy_was_set = false;
    }
    sh.connected = false;
    sh.connected_since = None;
}

/// Авто-миграция VLESS settings.vnext -> плоский settings для Xray-core v26
fn migrate_vless(outbound: &mut Value) {
    if outbound.get("protocol").and_then(|v| v.as_str()) != Some("vless") { return; }
    let Some(settings) = outbound.get_mut("settings").and_then(|v| v.as_object_mut()) else { return; };
    if let Some(vnext) = settings.get("vnext").and_then(|v| v.as_array()).and_then(|a| a.first()).cloned() {
        let mut flat = serde_json::Map::new();
        if let Some(addr) = vnext.get("address") { flat.insert("address".into(), addr.clone()); }
        if let Some(port) = vnext.get("port") { flat.insert("port".into(), port.clone()); }
        if let Some(user) = vnext.get("users").and_then(|v| v.as_array()).and_then(|a| a.first()) {
            if let Some(id) = user.get("id") { flat.insert("id".into(), id.clone()); }
            let enc = user.get("encryption").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("none");
            flat.insert("encryption".into(), json!(enc));
            if let Some(flow) = user.get("flow").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                flat.insert("flow".into(), json!(flow));
            }
        }
        *outbound.get_mut("settings").unwrap() = Value::Object(flat);
    }
}

fn prepare_runtime_config(raw: &Value, mode: &str) -> Value {
    let mut cfg = raw.clone();
    if let Some(obj) = cfg.as_object_mut() {
        obj.remove("remarks");
        obj.remove("remark");
        obj.insert("log".into(), json!({ "loglevel": "warning" }));

        if let Some(outs) = obj.get_mut("outbounds").and_then(|v| v.as_array_mut()) {
            for (i, o) in outs.iter_mut().enumerate() {
                if o.get("tag").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
                    if let Some(mo) = o.as_object_mut() { mo.insert("tag".into(), json!(format!("one-{}", i))); }
                }
                migrate_vless(o);
            }
        }

        let inbounds = if mode == "tun" {
            json!([{
                "tag": "hundred-tun",
                "protocol": "tun",
                "settings": { "name": "hundred", "mtu": 1400, "autoRoute": true, "strictRoute": false },
                "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
            }])
        } else {
            json!([
                {
                    "tag": "socks-in",
                    "port": SOCKS_PORT,
                    "listen": "127.0.0.1",
                    "protocol": "socks",
                    "settings": { "auth": "noauth", "udp": true },
                    "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
                },
                {
                    "tag": "http-in",
                    "port": HTTP_PORT,
                    "listen": "127.0.0.1",
                    "protocol": "http"
                }
            ])
        };

        let main_tag = if mode == "tun" { "hundred-tun" } else { "socks-in" };
        if let Some(rules) = obj.get_mut("routing").and_then(|r| r.get_mut("rules")).and_then(|v| v.as_array_mut()) {
            for r in rules.iter_mut() {
                if let Some(tags) = r.get_mut("inboundTag").and_then(|v| v.as_array_mut()) {
                    for t in tags.iter_mut() {
                        let s = t.as_str().unwrap_or("");
                        if matches!(s, "socks" | "http" | "mixed" | "tun" | "proxy" | "socks-in" | "http-in") {
                            *t = json!(main_tag);
                        }
                    }
                }
            }
        }
        obj.insert("inbounds".into(), inbounds);
    }
    cfg
}

fn parse_server_meta(item: &Value, idx: usize) -> Option<ServerItem> {
    let outs = item.get("outbounds")?.as_array()?;
    if outs.is_empty() { return None; }
    let name = item.get("remarks").or_else(|| item.get("remark")).or_else(|| item.get("name"))
        .and_then(|v| v.as_str()).map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty()).unwrap_or_else(|| format!("Локация {}", idx + 1));
    let is_auto = item.get("observatory").is_some()
        || item.get("burstObservatory").is_some()
        || item.get("routing").and_then(|r| r.get("balancers")).is_some();

    let mut proto = "XRAY".to_string();
    let mut host = String::new();
    let mut port: u16 = 0;
    for o in outs {
        let p = o.get("protocol").and_then(|v| v.as_str()).unwrap_or("");
        if matches!(p, "freedom" | "blackhole" | "dns" | "loopback" | "") { continue; }
        let net = o.get("streamSettings").and_then(|s| s.get("network")).and_then(|v| v.as_str()).unwrap_or("");
        let sec = o.get("streamSettings").and_then(|s| s.get("security")).and_then(|v| v.as_str()).unwrap_or("");
        proto = format!("{}{}{}{}",
            p.to_uppercase(),
            if net.is_empty() { "".into() } else { format!(" / {}", net.to_uppercase()) },
            if sec.is_empty() { "".into() } else { format!(" / {}", sec.to_uppercase()) },
            if is_auto { " · ГРУППА" } else { "" }
        );
        if let Some(st) = o.get("settings") {
            if let Some(vn) = st.get("vnext").and_then(|v| v.as_array()).and_then(|a| a.first()) {
                host = vn.get("address").and_then(|v| v.as_str()).unwrap_or("").into();
                port = vn.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            } else if let Some(sr) = st.get("servers").and_then(|v| v.as_array()).and_then(|a| a.first()) {
                host = sr.get("address").and_then(|v| v.as_str()).unwrap_or("").into();
                port = sr.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            } else {
                host = st.get("address").and_then(|v| v.as_str()).unwrap_or("").into();
                port = st.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            }
        }
        break;
    }
    Some(ServerItem { name, protocol: proto, host, port, is_auto, config: item.clone(), ping_ms: None })
}

fn decode_sub_body(body: &str) -> Vec<ServerItem> {
    let mut text = body.trim_start_matches('\u{feff}').trim().to_string();
    if text.starts_with('[') || text.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<Value>(&text) {
            let arr = if let Some(a) = val.as_array() { a.clone() } else { vec![val] };
            let mut list = vec![];
            for item in arr {
                if let Some(s) = parse_server_meta(&item, list.len()) { list.push(s); }
            }
            if !list.is_empty() { return list; }
        }
    }
    if !text.contains("://") {
        let b = text.replace(['\n', '\r', ' '], "").replace('-', "+").replace('_', "/");
        let padded = format!("{}{}", b, "=".repeat((4 - b.len() % 4) % 4));
        if let Ok(bytes) = general_purpose::STANDARD.decode(padded) {
            if let Ok(s) = String::from_utf8(bytes) { text = s; }
        }
    }
    // Базовый парсер ссылок vless:// / trojan:// / hy2://
    let mut list = vec![];
    for line in text.lines().map(|l| l.trim()).filter(|l| l.contains("://")) {
        if let Some(s) = parse_share_link(line, list.len()) { list.push(s); }
    }
    list
}

fn parse_share_link(line: &str, idx: usize) -> Option<ServerItem> {
    let parsed = url::Url::parse(line).ok()?;
    let scheme = parsed.scheme().to_lowercase();
    let host = parsed.host_str()?.to_string();
    let port = parsed.port().unwrap_or(443);
    let remark = parsed.fragment().map(|f| url_dec(f)).filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{} {}", scheme.to_uppercase(), idx + 1));
    let mut q = std::collections::HashMap::new();
    for (k, v) in parsed.query_pairs() { q.insert(k.to_string(), v.to_string()); }

    if scheme == "vless" {
        let net = q.get("type").cloned().unwrap_or_else(|| "tcp".into());
        let sec = q.get("security").cloned().unwrap_or_else(|| "none".into());
        let sni = q.get("sni").cloned().unwrap_or_else(|| host.clone());
        let fp = q.get("fp").cloned().unwrap_or_else(|| "chrome".into());
        let mut stream = json!({ "network": net, "security": sec });
        if sec == "reality" {
            stream["realitySettings"] = json!({
                "serverName": sni, "fingerprint": fp,
                "publicKey": q.get("pbk").cloned().unwrap_or_default(),
                "shortId": q.get("sid").cloned().unwrap_or_default()
            });
        } else if sec == "tls" {
            stream["tlsSettings"] = json!({ "serverName": sni, "fingerprint": fp });
        }
        if net == "xhttp" || net == "splithttp" {
            stream["xhttpSettings"] = json!({
                "path": q.get("path").cloned().unwrap_or_else(|| "/".into()),
                "host": q.get("host").cloned().unwrap_or_default(),
                "mode": q.get("mode").cloned().unwrap_or_else(|| "auto".into())
            });
        } else if net == "ws" {
            stream["wsSettings"] = json!({
                "path": q.get("path").cloned().unwrap_or_else(|| "/".into()),
                "headers": { "Host": q.get("host").cloned().unwrap_or_else(|| host.clone()) }
            });
        } else if net == "grpc" {
            stream["grpcSettings"] = json!({ "serviceName": q.get("serviceName").cloned().unwrap_or_default() });
        }
        let mut settings = json!({
            "address": host, "port": port,
            "id": url_dec(parsed.username()),
            "encryption": q.get("encryption").cloned().unwrap_or_else(|| "none".into())
        });
        if let Some(flow) = q.get("flow").filter(|f| !f.is_empty()) { settings["flow"] = json!(flow); }
        let cfg = json!({
            "remarks": remark,
            "outbounds": [
                { "tag": "proxy", "protocol": "vless", "settings": settings, "streamSettings": stream },
                { "tag": "direct", "protocol": "freedom" },
                { "tag": "block", "protocol": "blackhole" }
            ]
        });
        return parse_server_meta(&cfg, idx);
    }
    None
}

fn url_dec(s: &str) -> String {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(val) = u8::from_str_radix(std::str::from_utf8(&b[i+1..i+3]).unwrap_or(""), 16) {
                out.push(val); i += 3; continue;
            }
        }
        out.push(b[i]); i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn decode_hdr(v: Option<&reqwest::header::HeaderValue>) -> String {
    let s = v.and_then(|x| x.to_str().ok()).unwrap_or("").trim();
    if let Some(rest) = s.strip_prefix("base64:") {
        let b = rest.trim().replace('-', "+").replace('_', "/");
        let padded = format!("{}{}", b, "=".repeat((4 - b.len() % 4) % 4));
        if let Ok(bytes) = general_purpose::STANDARD.decode(padded) {
            if let Ok(txt) = String::from_utf8(bytes) { return txt; }
        }
    }
    s.to_string()
}

fn parse_userinfo(s: &str) -> (u64, u64, u64, u64) {
    let (mut up, mut dn, mut tot, mut exp) = (0, 0, 0, 0);
    for pair in s.split(';') {
        if let Some((k, v)) = pair.trim().split_once('=') {
            let n = v.trim().parse::<u64>().unwrap_or(0);
            match k.trim() {
                "upload" => up = n,
                "download" => dn = n,
                "total" => tot = n,
                "expire" => exp = n,
                _ => {}
            }
        }
    }
    (up, dn, tot, exp)
}

#[derive(Serialize)]
struct UiState {
    sub: Option<SubMeta>,
    servers: Vec<ServerItem>,
    selected: usize,
    mode: String,
    connected: bool,
    uptime_sec: u64,
    hwid: String,
    logs: Vec<String>,
    version: String,
}

fn make_ui(sh: &Shared) -> UiState {
    UiState {
        sub: sh.data.sub.clone(),
        servers: sh.data.servers.clone(),
        selected: sh.data.selected,
        mode: sh.data.mode.clone(),
        connected: sh.connected,
        uptime_sec: sh.connected_since.map(|i| i.elapsed().as_secs()).unwrap_or(0),
        hwid: sh.hwid.clone(),
        logs: sh.logs.iter().cloned().collect(),
        version: APP_VER.into(),
    }
}

#[tauri::command]
fn get_state(state: State<'_, Arc<Mutex<Shared>>>) -> Result<UiState, String> {
    let sh = state.lock().unwrap_or_else(|e| e.into_inner());
    Ok(make_ui(&sh))
}

#[tauri::command]
async fn import_source(source: String, state: State<'_, Arc<Mutex<Shared>>>) -> Result<UiState, String> {
    let src = source.trim().to_string();
    if src.is_empty() { return Err("Пустая строка".into()); }
    let hwid = { state.lock().unwrap_or_else(|e| e.into_inner()).hwid.clone() };
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build().map_err(|e| e.to_string())?;

    let (sub_url, is_code) = if src.starts_with("https://") {
        (src.clone(), false)
    } else if src.starts_with("vless://") {
        let servers = decode_sub_body(&src);
        if servers.is_empty() { return Err("Не удалось распознать ссылку".into()); }
        let mut sh = state.lock().unwrap_or_else(|e| e.into_inner());
        sh.data.servers = servers;
        sh.data.selected = 0;
        sh.data.sub = Some(SubMeta {
            title: "Импорт".into(), url: "".into(), upload: 0, download: 0, total: 0, expire: 0,
            announce: String::new(), page_url: String::new(), support_url: String::new(),
            updated_at: chrono_now(),
        });
        save_state(&sh);
        push_log(&mut sh, "Импортирована прямая ссылка");
        return Ok(make_ui(&sh));
    } else {
        let clean: String = src.to_uppercase().chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        if clean.len() != 10 { return Err("Код должен состоять из 10 символов".into()); }
        let resp = client.post("https://cabinet.hund.work/api/cabinet/one/redeem")
            .json(&json!({ "code": clean, "hwid": hwid, "device_os": os_name(), "app_version": APP_VER }))
            .send().await.map_err(|_| "Не удалось связаться с сервером кодов".to_string())?;
        if !resp.status().is_success() { return Err("Неверный или просроченный код".into()); }
        let val: Value = resp.json().await.map_err(|_| "Ошибка ответа сервера".to_string())?;
        let url = val.get("url").and_then(|v| v.as_str()).ok_or("Сервер не вернул ссылку")?.to_string();
        (url, true)
    };

    let target = if is_hund_url(&sub_url) && !sub_url.ends_with("/json") { format!("{}/json", sub_url) } else { sub_url.clone() };
    let resp = client.get(&target)
        .header("User-Agent", format!("HundredOne-Desktop/{}", APP_VER))
        .header("x-hwid", &hwid)
        .header("x-device-os", os_name())
        .header("x-app-version", APP_VER)
        .send().await.map_err(|e| format!("Ошибка загрузки: {}", e))?;

    if resp.status().as_u16() == 403 || resp.status().as_u16() == 426 {
        return Err("Неподдерживаемое приложение или превышен лимит устройств".into());
    }
    if !resp.status().is_success() { return Err(format!("HTTP {}", resp.status())); }

    let title = { let t = decode_hdr(resp.headers().get("profile-title")); if t.is_empty() { "Hundred VPN".into() } else { t } };
    let announce = decode_hdr(resp.headers().get("announce"));
    let page_url = decode_hdr(resp.headers().get("profile-web-page-url"));
    let support_url = decode_hdr(resp.headers().get("support-url"));
    let (up, dn, tot, exp) = parse_userinfo(&decode_hdr(resp.headers().get("subscription-userinfo")));
    let body = resp.text().await.map_err(|e| e.to_string())?;
    let servers = decode_sub_body(&body);
    if servers.is_empty() { return Err("Подписка пустая или формат не поддерживается".into()); }

    let mut sh = state.lock().unwrap_or_else(|e| e.into_inner());
    let count = servers.len();
    sh.data.servers = servers;
    sh.data.selected = 0;
    sh.data.sub = Some(SubMeta {
        title, url: sub_url, upload: up, download: dn, total: tot, expire: exp,
        announce, page_url, support_url, updated_at: chrono_now(),
    });
    save_state(&sh);
    push_log(&mut sh, format!("Загружена подписка ({} лок., код={})", count, is_code));
    Ok(make_ui(&sh))
}

#[tauri::command]
fn set_mode(mode: String, state: State<'_, Arc<Mutex<Shared>>>) -> Result<UiState, String> {
    let mut sh = state.lock().unwrap_or_else(|e| e.into_inner());
    sh.data.mode = if mode == "tun" { "tun".into() } else { "proxy".into() };
    save_state(&sh);
    push_log(&mut sh, format!("Режим: {}", sh.data.mode));
    Ok(make_ui(&sh))
}

#[tauri::command]
fn select_server(index: usize, state: State<'_, Arc<Mutex<Shared>>>) -> Result<UiState, String> {
    let was_connected = {
        let mut sh = state.lock().unwrap_or_else(|e| e.into_inner());
        if index >= sh.data.servers.len() { return Err("Неверный индекс".into()); }
        sh.data.selected = index;
        save_state(&sh);
        sh.connected
    };
    if was_connected { return start_vpn(state); }
    let sh = state.lock().unwrap_or_else(|e| e.into_inner());
    Ok(make_ui(&sh))
}

#[tauri::command]
fn start_vpn(state: State<'_, Arc<Mutex<Shared>>>) -> Result<UiState, String> {
    let mut sh = state.lock().unwrap_or_else(|e| e.into_inner());
    stop_core(&mut sh);
    if sh.data.servers.is_empty() { return Err("Сначала добавь подписку".into()); }
    let idx = sh.data.selected.min(sh.data.servers.len() - 1);
    let srv = sh.data.servers[idx].clone();
    let mode = sh.data.mode.clone();
    let exe = xray_exe_path(&sh.res_dir);
    let cfg = prepare_runtime_config(&srv.config, &mode);
    let cfg_path = sh.data_path.parent().unwrap().join("runtime.json");
    fs::write(&cfg_path, serde_json::to_string(&cfg).unwrap()).map_err(|e| e.to_string())?;

    let mut cmd = Command::new(&exe);
    cmd.args(["run", "-c"]).arg(&cfg_path).stdout(Stdio::piped()).stderr(Stdio::piped());
    let geo_dir = sh.res_dir.join("resources");
    if geo_dir.exists() { cmd.env("XRAY_LOCATION_ASSET", &geo_dir); }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }

    let mut child = cmd.spawn().map_err(|e| format!("Не удалось запустить Xray ({:?}): {}", exe, e))?;
    let log_state = state.inner().clone();
    if let Some(err) = child.stderr.take() {
        std::thread::spawn(move || {
            for line in BufReader::new(err).lines().flatten() {
                if let Ok(mut g) = log_state.lock() { push_log(&mut g, format!("xray: {}", line)); }
            }
        });
    }
    std::thread::sleep(Duration::from_millis(250));
    if let Ok(Some(exit)) = child.try_wait() {
        return Err(format!("Xray завершился ({}). В TUN-режиме нужны права админа!", exit));
    }

    sh.child = Some(child);
    sh.connected = true;
    sh.connected_since = Some(Instant::now());
    if mode == "proxy" {
        set_system_proxy(true);
        sh.proxy_was_set = true;
    }
    push_log(&mut sh, format!("Подключено: {} ({})", srv.name, mode));
    Ok(make_ui(&sh))
}

#[tauri::command]
fn stop_vpn(state: State<'_, Arc<Mutex<Shared>>>) -> Result<UiState, String> {
    let mut sh = state.lock().unwrap_or_else(|e| e.into_inner());
    stop_core(&mut sh);
    push_log(&mut sh, "Отключено");
    Ok(make_ui(&sh))
}

#[tauri::command]
async fn ping_all(state: State<'_, Arc<Mutex<Shared>>>) -> Result<UiState, String> {
    let servers = { state.lock().unwrap_or_else(|e| e.into_inner()).data.servers.clone() };
    let mut handles = Vec::new();
    for (i, s) in servers.into_iter().enumerate() {
        handles.push(tauri::async_runtime::spawn(async move {
            if s.is_auto || s.host.is_empty() || s.port == 0 { return (i, None); }
            let t0 = Instant::now();
            let res = tokio::time::timeout(
                Duration::from_secs(3),
                tokio::net::TcpStream::connect(format!("{}:{}", s.host, s.port)),
            ).await;
            let ms = match res {
                Ok(Ok(_)) => Some(t0.elapsed().as_millis() as i64),
                _ => Some(-1),
            };
            (i, ms)
        }));
    }
    let mut sh_updates = Vec::new();
    for h in handles {
        if let Ok(pair) = h.await { sh_updates.push(pair); }
    }
    let mut sh = state.lock().unwrap_or_else(|e| e.into_inner());
    for (i, ms) in sh_updates {
        if let Some(s) = sh.data.servers.get_mut(i) { s.ping_ms = ms; }
    }
    push_log(&mut sh, "Замер пинга завершён");
    Ok(make_ui(&sh))
}

#[tauri::command]
fn clear_logs(state: State<'_, Arc<Mutex<Shared>>>) -> Result<UiState, String> {
    let mut sh = state.lock().unwrap_or_else(|e| e.into_inner());
    sh.logs.clear();
    Ok(make_ui(&sh))
}

fn chrono_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let dir = app.path().app_data_dir().unwrap_or_else(|_| PathBuf::from("."));
            let _ = fs::create_dir_all(&dir);
            let data_path = dir.join("state.json");
            let loaded: PersistedState = fs::read_to_string(&data_path)
                .ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
            let res_dir = app.path().resource_dir().unwrap_or_else(|_| PathBuf::from("."));
            let shared = Arc::new(Mutex::new(Shared {
                data: loaded, data_path, res_dir, child: None, connected: false,
                connected_since: None, logs: VecDeque::new(), hwid: compute_hwid(), proxy_was_set: false,
            }));
            app.manage(shared.clone());

            let show = MenuItem::with_id(app, "show", "Показать Hundred One", true, None::<&str>)?;
            let disc = MenuItem::with_id(app, "disc", "Отключить VPN", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &disc, &quit])?;
            let sh_menu = shared.clone();
            let mut tray = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("Hundred One")
                .on_menu_event(move |app, ev| match ev.id.as_ref() {
                    "show" => { if let Some(w) = app.get_webview_window("main") { let _ = w.show(); let _ = w.set_focus(); } }
                    "disc" => { let mut sh = sh_menu.lock().unwrap_or_else(|e| e.into_inner()); stop_core(&mut sh); }
                    "quit" => { let mut sh = sh_menu.lock().unwrap_or_else(|e| e.into_inner()); stop_core(&mut sh); app.exit(0); }
                    _ => {}
                })
                .on_tray_icon_event(|tray, ev| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                        if let Some(w) = tray.app_handle().get_webview_window("main") { let _ = w.show(); let _ = w.set_focus(); }
                    }
                });
            if let Some(ic) = app.default_window_icon() { tray = tray.icon(ic.clone()); }
            tray.build(app)?;

            if let Some(win) = app.get_webview_window("main") {
                let w_clone = win.clone();
                win.on_window_event(move |ev| {
                    if let WindowEvent::CloseRequested { api, .. } = ev {
                        api.prevent_close();
                        let _ = w_clone.hide();
                    }
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_state, import_source, set_mode, select_server, start_vpn, stop_vpn, ping_all, clear_logs
        ])
        .run(tauri::generate_context!())
        .expect("error running Hundred One");
}
