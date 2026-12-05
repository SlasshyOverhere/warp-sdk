use crate::json::{escape, Json};
use crate::{Error, Result};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

pub(crate) fn request(control: &str, token: &str, cmd: &str, timeout: Duration) -> Result<Json> {
    let (host, port) = split_host_port(control)?;
    let mut stream = connect(&host, port, timeout)
        .map_err(|err| Error::Daemon(format!("control {control} failed: {err}")))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let payload = format!(
        "{{\"token\":\"{}\",\"cmd\":\"{}\"}}\n",
        escape(token),
        escape(cmd)
    );
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Err(Error::Daemon(format!(
            "control {cmd} closed without a response"
        )));
    }
    let value = Json::parse(line.trim())
        .map_err(|err| Error::Protocol(format!("malformed control response: {err}")))?;
    if value.get("ok").and_then(Json::as_bool) != Some(true) {
        let message = value
            .get("error")
            .and_then(Json::as_str)
            .unwrap_or("control request rejected");
        return Err(Error::Daemon(message.to_string()));
    }
    Ok(value)
}

fn connect(host: &str, port: u16, timeout: Duration) -> std::io::Result<TcpStream> {
    let addrs = (host, port).to_socket_addrs()?;
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(err) => last = Some(err),
        }
    }
    Err(last.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no addresses")
    }))
}

fn split_host_port(address: &str) -> Result<(String, u16)> {
    let (host, port) = address
        .rsplit_once(':')
        .ok_or_else(|| Error::Daemon(format!("control address \"{address}\" has no port")))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port
        .parse()
        .map_err(|_| Error::Daemon(format!("control address \"{address}\" has a bad port")))?;
    if host.is_empty() || port == 0 {
        return Err(Error::Daemon(format!(
            "control address \"{address}\" is not usable"
        )));
    }
    Ok((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_host_and_port() {
        assert_eq!(
            split_host_port("127.0.0.1:8080").unwrap(),
            ("127.0.0.1".to_string(), 8080)
        );
        assert_eq!(split_host_port("[::1]:9").unwrap(), ("::1".to_string(), 9));
        assert!(split_host_port("127.0.0.1").is_err());
        assert!(split_host_port("127.0.0.1:0").is_err());
        assert!(split_host_port("127.0.0.1:nope").is_err());
    }
}
