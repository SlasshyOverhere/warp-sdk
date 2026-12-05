use crate::control;
use crate::json::Json;
use crate::{Error, Result};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const STARTUP_TIMEOUT: Duration = Duration::from_secs(120);
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const TAIL_LINES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogStream {
    Stdout,
    Stderr,
}

type LogFn = Arc<dyn Fn(&str, LogStream) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct WarpInfo {
    pub pid: u32,
    pub protocol: u32,
    pub version: String,
    pub socks: String,
    pub http: Option<String>,
    pub control: String,
    pub token: String,
    pub data_dir: Option<String>,
    pub started_at: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub pid: u32,
    pub version: String,
    pub socks: String,
    pub http: Option<String>,
    pub control: String,
    pub uptime: String,
    pub endpoint: String,
    pub active_conns: i64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub rotations: u64,
    pub failed_rotations: u64,
    pub recent_egress: Vec<String>,
    pub used_egress: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    pub old: String,
    pub next: String,
}

pub fn default_data_dir() -> PathBuf {
    if cfg!(windows) {
        let base = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home().join("AppData").join("Roaming"));
        base.join("warpsdk")
    } else if cfg!(target_os = "macos") {
        home()
            .join("Library")
            .join("Application Support")
            .join("warpsdk")
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home().join(".config"))
            .join("warpsdk")
    }
}

fn home() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_default()
}

pub struct WarpBuilder {
    command: Vec<String>,
    data_dir: Option<PathBuf>,
    http: bool,
    allow_remote: bool,
    license: Option<String>,
    endpoints: Vec<String>,
    mtu: u32,
    debug: bool,
    args: Vec<String>,
    env: Vec<(String, String)>,
    startup_timeout: Duration,
    on_log: Option<LogFn>,
}

impl Default for WarpBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl WarpBuilder {
    pub fn new() -> Self {
        let command = match std::env::var("WARPD_BIN") {
            Ok(binary) if !binary.is_empty() => vec![binary],
            _ => vec!["warpd".to_string()],
        };
        WarpBuilder {
            command,
            data_dir: None,
            http: true,
            allow_remote: false,
            license: None,
            endpoints: Vec::new(),
            mtu: 0,
            debug: false,
            args: Vec::new(),
            env: Vec::new(),
            startup_timeout: STARTUP_TIMEOUT,
            on_log: None,
        }
    }

    pub fn command(mut self, command: Vec<String>) -> Self {
        self.command = command;
        self
    }

    pub fn data_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.data_dir = Some(dir.as_ref().to_path_buf());
        self
    }

    pub fn http(mut self, enabled: bool) -> Self {
        self.http = enabled;
        self
    }

    pub fn allow_remote(mut self, enabled: bool) -> Self {
        self.allow_remote = enabled;
        self
    }

    pub fn license(mut self, license: impl Into<String>) -> Self {
        self.license = Some(license.into());
        self
    }

    pub fn endpoints(mut self, endpoints: Vec<String>) -> Self {
        self.endpoints = endpoints;
        self
    }

    pub fn mtu(mut self, mtu: u32) -> Self {
        self.mtu = mtu;
        self
    }

    pub fn debug(mut self, enabled: bool) -> Self {
        self.debug = enabled;
        self
    }

    pub fn args(mut self, args: Vec<String>) -> Self {
        self.args = args;
        self
    }

    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    pub fn startup_timeout(mut self, timeout: Duration) -> Self {
        self.startup_timeout = timeout;
        self
    }

    pub fn on_log<F>(mut self, callback: F) -> Self
    where
        F: Fn(&str, LogStream) + Send + Sync + 'static,
    {
        self.on_log = Some(Arc::new(callback));
        self
    }

    pub fn start(self) -> Result<Warp> {
        let program = self
            .command
            .first()
            .cloned()
            .ok_or_else(|| Error::Daemon("command must not be empty".to_string()))?;
        let mut command = Command::new(&program);
        command
            .args(&self.command[1..])
            .arg("run")
            .args(run_args(&self));
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in &self.env {
            command.env(key, value);
        }
        let mut child = command.spawn().map_err(|err| {
            Error::Daemon(format!(
                "failed to start \"{program}\": {err}. Install warpd or set WARPD_BIN."
            ))
        })?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| Error::Daemon("daemon stdout unavailable".to_string()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| Error::Daemon("daemon stderr unavailable".to_string()))?;

        let (tx, rx) = mpsc::channel::<String>();
        let stdout_log = self.on_log.clone();
        thread::spawn(move || {
            let mut ready = false;
            for line in BufReader::new(stdout)
                .lines()
                .map_while(std::result::Result::ok)
            {
                if !ready {
                    if let Ok(value) = Json::parse(&line) {
                        if value.get("event").and_then(Json::as_str) == Some("ready") {
                            ready = true;
                            if tx.send(line).is_err() {
                                return;
                            }
                            continue;
                        }
                    }
                }
                if let Some(callback) = &stdout_log {
                    callback(&line, LogStream::Stdout);
                }
            }
        });

        let tail = Arc::new(Mutex::new(Vec::<String>::new()));
        let stderr_tail = Arc::clone(&tail);
        let stderr_log = self.on_log.clone();
        thread::spawn(move || {
            for line in BufReader::new(stderr)
                .lines()
                .map_while(std::result::Result::ok)
            {
                if let Ok(mut lines) = stderr_tail.lock() {
                    lines.push(line.clone());
                    if lines.len() > TAIL_LINES {
                        lines.remove(0);
                    }
                }
                if let Some(callback) = &stderr_log {
                    callback(&line, LogStream::Stderr);
                }
            }
        });

        match rx.recv_timeout(self.startup_timeout) {
            Ok(line) => {
                let value = Json::parse(&line).map_err(Error::Protocol)?;
                let info = normalize_info(&value)?;
                Ok(Warp {
                    info: Some(info),
                    child: Some(child),
                    attached: false,
                })
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(Error::Daemon(format!(
                    "daemon was not ready after {:?}",
                    self.startup_timeout
                )))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let status = child.wait().ok();
                let detail = tail
                    .lock()
                    .map(|lines| lines.join("\n"))
                    .unwrap_or_default();
                let code = status
                    .map(|status| match status.code() {
                        Some(code) => code.to_string(),
                        None => "signal".to_string(),
                    })
                    .unwrap_or_else(|| "unknown".to_string());
                let suffix = if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                };
                Err(Error::Daemon(format!(
                    "daemon exited before it was ready (code {code}){suffix}"
                )))
            }
        }
    }
}

pub struct Warp {
    info: Option<WarpInfo>,
    child: Option<Child>,
    attached: bool,
}

impl Warp {
    pub fn builder() -> WarpBuilder {
        WarpBuilder::new()
    }

    pub fn attach(control: &str, token: &str) -> Result<Warp> {
        if control.is_empty() || token.is_empty() {
            return Err(Error::Daemon(
                "attach needs a control address and token".to_string(),
            ));
        }
        let value = control::request(control, token, "status", REQUEST_TIMEOUT)?;
        let stats = normalize_stats(&value);
        if stats.socks.is_empty() {
            return Err(Error::Daemon(
                "daemon did not report a SOCKS address".to_string(),
            ));
        }
        Ok(Warp {
            info: Some(WarpInfo {
                pid: stats.pid,
                protocol: 1,
                version: stats.version,
                socks: stats.socks,
                http: stats.http,
                control: control.to_string(),
                token: token.to_string(),
                data_dir: None,
                started_at: None,
            }),
            child: None,
            attached: true,
        })
    }

    pub fn from_state(data_dir: impl AsRef<Path>) -> Result<Warp> {
        let path = data_dir.as_ref().join("warpd.json");
        let text = fs::read_to_string(&path).map_err(|err| {
            Error::Daemon(format!("no daemon state at {}: {err}", path.display()))
        })?;
        let value = Json::parse(&text).map_err(|err| {
            Error::Protocol(format!(
                "malformed daemon state at {}: {err}",
                path.display()
            ))
        })?;
        let control = string_field(&value, "control")
            .ok_or_else(|| Error::Daemon("daemon state is missing control".to_string()))?;
        let token = string_field(&value, "token")
            .ok_or_else(|| Error::Daemon("daemon state is missing token".to_string()))?;
        Warp::attach(&control, &token)
    }

    pub fn info(&self) -> Option<&WarpInfo> {
        self.info.as_ref()
    }

    pub fn socks_url(&self) -> Result<String> {
        Ok(format!("socks5h://{}", self.require_info()?.socks))
    }

    pub fn http_url(&self) -> Result<Option<String>> {
        Ok(self
            .require_info()?
            .http
            .as_ref()
            .map(|addr| format!("http://{addr}")))
    }

    pub fn env(&self) -> Result<BTreeMap<String, String>> {
        let info = self.require_info()?;
        let mut env = BTreeMap::new();
        env.insert("ALL_PROXY".to_string(), format!("socks5h://{}", info.socks));
        if let Some(http) = &info.http {
            env.insert("HTTP_PROXY".to_string(), format!("http://{http}"));
            env.insert("HTTPS_PROXY".to_string(), format!("http://{http}"));
        }
        env.insert(
            "NO_PROXY".to_string(),
            "localhost,127.0.0.1,::1".to_string(),
        );
        let lower: Vec<(String, String)> = env
            .iter()
            .map(|(key, value)| (key.to_lowercase(), value.clone()))
            .collect();
        env.extend(lower);
        Ok(env)
    }

    pub fn stats(&self) -> Result<Stats> {
        let info = self.require_info()?;
        let value = control::request(&info.control, &info.token, "status", REQUEST_TIMEOUT)?;
        Ok(normalize_stats(&value))
    }

    pub fn rotate(&self) -> Result<Rotation> {
        let info = self.require_info()?;
        let value = control::request(&info.control, &info.token, "rotate", REQUEST_TIMEOUT)?;
        Ok(Rotation {
            old: string_field(&value, "old").unwrap_or_default(),
            next: string_field(&value, "next").unwrap_or_default(),
        })
    }

    pub fn egress(&self) -> Result<String> {
        let info = self.require_info()?;
        let value = control::request(&info.control, &info.token, "egress", REQUEST_TIMEOUT)?;
        Ok(string_field(&value, "egress").unwrap_or_default())
    }

    pub fn stop(&mut self) {
        if self.attached {
            self.detach();
            return;
        }
        let _ = self.shutdown();
    }

    pub fn shutdown(&mut self) -> Result<()> {
        if let Some(info) = self.info.take() {
            let _ = control::request(&info.control, &info.token, "stop", STOP_TIMEOUT);
        }
        if let Some(mut child) = self.child.take() {
            let deadline = Instant::now() + STOP_TIMEOUT;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Ok(None) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    Err(_) => break,
                }
            }
        }
        Ok(())
    }

    pub fn detach(&mut self) {
        self.info = None;
        self.attached = false;
    }

    fn require_info(&self) -> Result<&WarpInfo> {
        self.info
            .as_ref()
            .ok_or_else(|| Error::Daemon("daemon is not running".to_string()))
    }
}

impl Drop for Warp {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_args(builder: &WarpBuilder) -> Vec<String> {
    let mut args = vec![
        "-socks".to_string(),
        "127.0.0.1:0".to_string(),
        "-http".to_string(),
        "127.0.0.1:0".to_string(),
    ];
    if !builder.http {
        args.push("-no-http".to_string());
    }
    if let Some(dir) = &builder.data_dir {
        args.push("-data-dir".to_string());
        args.push(dir.display().to_string());
    }
    if builder.allow_remote {
        args.push("-allow-remote".to_string());
    }
    if let Some(license) = &builder.license {
        args.push("-license".to_string());
        args.push(license.clone());
    }
    if !builder.endpoints.is_empty() {
        args.push("-endpoints".to_string());
        args.push(builder.endpoints.join(","));
    }
    if builder.mtu > 0 {
        args.push("-mtu".to_string());
        args.push(builder.mtu.to_string());
    }
    if builder.debug {
        args.push("-debug".to_string());
    }
    args.extend(builder.args.iter().cloned());
    args
}

fn string_field(value: &Json, key: &str) -> Option<String> {
    value.get(key).and_then(Json::as_str).map(str::to_string)
}

fn string_list(value: &Json, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(Json::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn number(value: &Json, key: &str) -> u64 {
    value.get(key).and_then(Json::as_u64).unwrap_or(0)
}

fn normalize_info(value: &Json) -> Result<WarpInfo> {
    if value.get("event").and_then(Json::as_str) != Some("ready") {
        return Err(Error::Protocol(
            "daemon did not send a ready line".to_string(),
        ));
    }
    if let Some(protocol) = value.get("protocol").and_then(Json::as_u64) {
        if protocol != 1 {
            return Err(Error::Protocol(format!(
                "daemon speaks protocol {protocol}, this SDK speaks 1"
            )));
        }
    }
    let required = |key: &str| -> Result<String> {
        string_field(value, key)
            .ok_or_else(|| Error::Protocol(format!("ready line is missing \"{key}\"")))
    };
    Ok(WarpInfo {
        pid: number(value, "pid") as u32,
        protocol: 1,
        version: string_field(value, "version").unwrap_or_default(),
        socks: required("socks")?,
        http: string_field(value, "http"),
        control: required("control")?,
        token: required("token")?,
        data_dir: string_field(value, "dataDir"),
        started_at: string_field(value, "startedAt"),
    })
}

fn normalize_stats(value: &Json) -> Stats {
    Stats {
        pid: number(value, "pid") as u32,
        version: string_field(value, "version").unwrap_or_default(),
        socks: string_field(value, "socks").unwrap_or_default(),
        http: string_field(value, "http"),
        control: string_field(value, "control").unwrap_or_default(),
        uptime: string_field(value, "uptime").unwrap_or_default(),
        endpoint: string_field(value, "endpoint").unwrap_or_default(),
        active_conns: number(value, "activeConns") as i64,
        tx_bytes: number(value, "txBytes"),
        rx_bytes: number(value, "rxBytes"),
        rotations: number(value, "rotations"),
        failed_rotations: number(value, "failedRotations"),
        recent_egress: string_list(value, "recentEgress"),
        used_egress: string_list(value, "usedEgress"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_default_run_arguments() {
        let args = run_args(&WarpBuilder::new());
        assert_eq!(args[0], "-socks");
        assert_eq!(args[1], "127.0.0.1:0");
        assert_eq!(args[2], "-http");
        assert_eq!(args[3], "127.0.0.1:0");
        assert!(!args.contains(&"-no-http".to_string()));
    }

    #[test]
    fn builds_every_option() {
        let args = run_args(
            &WarpBuilder::new()
                .http(false)
                .data_dir("/tmp/warp")
                .allow_remote(true)
                .license("key")
                .endpoints(vec!["a:1".to_string(), "b:2".to_string()])
                .mtu(1280)
                .debug(true)
                .args(vec!["-quiet".to_string()]),
        );
        assert!(args.contains(&"-no-http".to_string()));
        assert!(args
            .windows(2)
            .any(|pair| pair == ["-data-dir", "/tmp/warp"]));
        assert!(args.contains(&"-allow-remote".to_string()));
        assert!(args.windows(2).any(|pair| pair == ["-license", "key"]));
        assert!(args
            .windows(2)
            .any(|pair| pair == ["-endpoints", "a:1,b:2"]));
        assert!(args.windows(2).any(|pair| pair == ["-mtu", "1280"]));
        assert!(args.contains(&"-debug".to_string()));
        assert_eq!(args.last().unwrap(), "-quiet");
    }

    #[test]
    fn builds_proxy_environment() {
        let warp = Warp {
            info: Some(WarpInfo {
                pid: 1,
                protocol: 1,
                version: String::new(),
                socks: "127.0.0.1:1".to_string(),
                http: Some("127.0.0.1:2".to_string()),
                control: "127.0.0.1:3".to_string(),
                token: "t".to_string(),
                data_dir: None,
                started_at: None,
            }),
            child: None,
            attached: true,
        };
        let env = warp.env().unwrap();
        assert_eq!(env["ALL_PROXY"], "socks5h://127.0.0.1:1");
        assert_eq!(env["HTTPS_PROXY"], "http://127.0.0.1:2");
        assert_eq!(env["http_proxy"], "http://127.0.0.1:2");
        std::mem::forget(warp);
    }
}
