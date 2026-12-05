use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use warp_sdk::Warp;

fn serve(stream: TcpStream, token: &str) {
    let control = stream
        .local_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_default();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap() > 0 {
        let response = if !line.contains(token) {
            "{\"ok\":false,\"error\":\"invalid control token\"}\n".to_string()
        } else if line.contains("\"status\"") {
            format!(
                "{{\"ok\":true,\"pid\":4242,\"version\":\"fake\",\"socks\":\"127.0.0.1:1111\",\"http\":\"127.0.0.1:2222\",\"control\":\"{control}\",\"uptime\":\"3s\",\"endpoint\":\"203.0.113.10:2408\",\"activeConns\":2,\"txBytes\":10,\"rxBytes\":20,\"rotations\":1,\"failedRotations\":0,\"recentEgress\":[\"203.0.113.1\"],\"usedEgress\":[]}}\n"
            )
        } else if line.contains("\"rotate\"") {
            "{\"ok\":true,\"old\":\"203.0.113.1\",\"next\":\"203.0.113.2\"}\n".to_string()
        } else if line.contains("\"egress\"") {
            "{\"ok\":true,\"egress\":\"203.0.113.1\"}\n".to_string()
        } else if line.contains("\"stop\"") {
            "{\"ok\":true,\"stopping\":true}\n".to_string()
        } else {
            "{\"ok\":false,\"error\":\"unknown command\"}\n".to_string()
        };
        writer.write_all(response.as_bytes()).unwrap();
        writer.flush().unwrap();
        line.clear();
    }
}

fn spawn_server(token: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || serve(stream, token));
        }
    });
    addr
}

#[test]
fn attach_controls_the_daemon() {
    let addr = spawn_server("good-token");
    let mut warp = Warp::attach(&addr, "good-token").unwrap();
    assert_eq!(warp.info().unwrap().pid, 4242);
    assert_eq!(warp.socks_url().unwrap(), "socks5h://127.0.0.1:1111");
    assert_eq!(
        warp.http_url().unwrap().as_deref(),
        Some("http://127.0.0.1:2222")
    );
    assert_eq!(warp.env().unwrap()["HTTPS_PROXY"], "http://127.0.0.1:2222");
    let stats = warp.stats().unwrap();
    assert_eq!(stats.endpoint, "203.0.113.10:2408");
    assert_eq!(stats.tx_bytes, 10);
    assert_eq!(stats.recent_egress, vec!["203.0.113.1".to_string()]);
    assert_eq!(warp.rotate().unwrap().next, "203.0.113.2");
    assert_eq!(warp.egress().unwrap(), "203.0.113.1");
    warp.stop();
    assert!(warp.info().is_none());
}

#[test]
fn attach_rejects_a_bad_token() {
    let addr = spawn_server("good-token");
    let error = match Warp::attach(&addr, "wrong-token") {
        Ok(_) => panic!("attach succeeded with a bad token"),
        Err(error) => error,
    };
    assert!(
        error.to_string().contains("invalid control token"),
        "{error}"
    );
}

#[test]
fn from_state_reads_the_state_file() {
    let addr = spawn_server("state-token");
    let dir = std::env::temp_dir().join(format!("warp-rs-state-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("warpd.json"),
        format!("{{\"control\":\"{addr}\",\"token\":\"state-token\"}}"),
    )
    .unwrap();
    let warp = Warp::from_state(&dir).unwrap();
    assert_eq!(warp.info().unwrap().socks, "127.0.0.1:1111");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn from_state_requires_a_state_file() {
    let dir = std::env::temp_dir().join(format!("warp-rs-missing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let error = match Warp::from_state(&dir) {
        Ok(_) => panic!("from_state succeeded without a state file"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("no daemon state"), "{error}");
}

#[test]
fn default_data_dir_is_named_warpsdk() {
    assert!(warp_sdk::default_data_dir().ends_with("warpsdk"));
}
