//! Minimal blocking HTTP/1.1 client for the OSWorld guest server (`desktop_env/server/main.py` in the image), enough
//! for `/platform`, `/execute`, `/screenshot`. Every request uses `Connection: close` and reads to EOF.

use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// Largest reply drumsd reads from an env's guest server on the general request path.
pub const MAX_GUEST_REPLY: u64 = 64 << 20;

#[derive(Clone, Debug)]
pub struct Guest {
    pub addr: SocketAddr,
    pub timeout: Duration,
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

fn dechunk(mut b: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = vec![];
    loop {
        let i = b.windows(2).position(|w| w == b"\r\n").ok_or_else(|| io::Error::other("bad chunk"))?;
        let n =
            usize::from_str_radix(std::str::from_utf8(&b[..i]).map_err(io::Error::other)?.split(';').next().unwrap().trim(), 16).map_err(io::Error::other)?;
        b = &b[i + 2..];
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&b[..n.min(b.len())]);
        b = &b[(n + 2).min(b.len())..];
    }
}

pub fn parse_response(raw: &[u8]) -> io::Result<Response> {
    let he = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| io::Error::other("no HTTP header end"))?;
    let head = String::from_utf8_lossy(&raw[..he]).to_string();
    let status: u16 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| io::Error::other(format!("bad status line {head:?}")))?;
    let mut body = raw[he + 4..].to_vec();
    let lower = head.to_ascii_lowercase();
    if lower.contains("transfer-encoding: chunked") {
        body = dechunk(&body)?;
    } else if let Some(cl) = lower.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse::<usize>().ok()) {
        body.truncate(cl);
    }
    Ok(Response { status, body })
}

/// Percent-encoding for a form field: unreserved characters stay, everything else is %XX (space too, never `+`).
pub fn form_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

impl Guest {
    pub fn new(port: u16, timeout: Duration) -> Guest {
        Guest { addr: SocketAddr::from(([127, 0, 0, 1], port)), timeout }
    }

    /// One request. A guest that does not answer within `timeout` gives an error of kind TimedOut that says so.
    /// (A socket read or write past SO_RCVTIMEO/SO_SNDTIMEO fails with EAGAIN, which std reports as "Resource
    /// temporarily unavailable (os error 11)": that is how 479 slow state-hash replies at 256 envs were reported.)
    pub fn request(&self, method: &str, path: &str, body: Option<&Value>) -> io::Result<Response> {
        self.request_inner(method, path, body).map_err(|e| match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
                io::Error::new(io::ErrorKind::TimedOut, format!("guest did not answer {method} {path} within {:.1} s ({e})", self.timeout.as_secs_f64()))
            }
            _ => e,
        })
    }

    fn request_inner(&self, method: &str, path: &str, body: Option<&Value>) -> io::Result<Response> {
        let mut s = TcpStream::connect_timeout(&self.addr, self.timeout)?;
        s.set_read_timeout(Some(self.timeout))?;
        s.set_write_timeout(Some(self.timeout))?;
        s.set_nodelay(true)?;
        let payload = body.map(|b| serde_json::to_vec(b).unwrap()).unwrap_or_default();
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAccept: */*\r\n");
        if body.is_some() {
            req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", payload.len()));
        }
        req.push_str("\r\n");
        let mut buf = req.into_bytes();
        buf.extend_from_slice(&payload);
        s.write_all(&buf)?;
        // The guest server runs inside the env, so its reply is untrusted: cap it (a full-screen PNG and any normal
        // command output are far below this), or a streaming reply would grow root drumsd's memory without bound.
        let mut raw = vec![];
        (&mut s).take(MAX_GUEST_REPLY + 1).read_to_end(&mut raw)?;
        if raw.len() as u64 > MAX_GUEST_REPLY {
            return Err(io::Error::other(format!("guest reply to {method} {path} is larger than {} MiB", MAX_GUEST_REPLY >> 20)));
        }
        parse_response(&raw)
    }

    /// One request with a raw body and a cap on the reply: a reply larger than `max_reply` bytes (head and body) is an
    /// error, read no further (the verifier broker reads files of any size the agent made).
    pub fn request_raw(&self, method: &str, path: &str, content_type: &str, payload: &[u8], max_reply: u64) -> io::Result<Response> {
        let r = (|| {
            let mut s = TcpStream::connect_timeout(&self.addr, self.timeout)?;
            s.set_read_timeout(Some(self.timeout))?;
            s.set_write_timeout(Some(self.timeout))?;
            s.set_nodelay(true)?;
            let head = format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAccept: */*\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            );
            let mut buf = head.into_bytes();
            buf.extend_from_slice(payload);
            s.write_all(&buf)?;
            let mut raw = vec![];
            (&mut s).take(max_reply.saturating_add(1)).read_to_end(&mut raw)?;
            if raw.len() as u64 > max_reply {
                return Err(io::Error::other(format!("guest reply to {method} {path} is larger than {max_reply} bytes")));
            }
            parse_response(&raw)
        })();
        r.map_err(|e| match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
                io::Error::new(io::ErrorKind::TimedOut, format!("guest did not answer {method} {path} within {:.1} s ({e})", self.timeout.as_secs_f64()))
            }
            _ => e,
        })
    }

    /// POST an `application/x-www-form-urlencoded` body (the guest's `/file` route reads `file_path` from a form).
    pub fn post_form(&self, path: &str, fields: &[(&str, &str)], max_reply: u64) -> io::Result<Response> {
        let body = fields.iter().map(|(k, v)| format!("{}={}", form_escape(k), form_escape(v))).collect::<Vec<_>>().join("&");
        self.request_raw("POST", path, "application/x-www-form-urlencoded", body.as_bytes(), max_reply)
    }

    pub fn platform(&self) -> io::Result<String> {
        let r = self.request("GET", "/platform", None)?;
        Ok(String::from_utf8_lossy(&r.body).trim().to_string())
    }

    /// POST /execute; fails unless status == success and returncode == 0 (as iarun.guest.Guest.execute).
    pub fn execute(&self, command: Value, shell: bool) -> io::Result<Value> {
        let r = self.request("POST", "/execute", Some(&json!({"command": command, "shell": shell})))?;
        let v: Value = serde_json::from_slice(&r.body).map_err(|e| io::Error::other(format!("/execute HTTP {}: {e}", r.status)))?;
        if v["status"] != "success" {
            return Err(io::Error::other(format!("/execute failed: {}", v.to_string().chars().take(400).collect::<String>())));
        }
        Ok(v)
    }

    pub fn sh(&self, cmd: &str) -> io::Result<String> {
        let v = self.execute(json!(cmd), true)?;
        if v["returncode"] != 0 {
            return Err(io::Error::other(format!("guest command rc={} err={}", v["returncode"], v["error"])));
        }
        Ok(v["output"].as_str().unwrap_or("").to_string())
    }

    pub fn screenshot(&self) -> io::Result<Vec<u8>> {
        let r = self.request("GET", "/screenshot", None)?;
        if !r.body.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Err(io::Error::other(format!("/screenshot did not return a PNG (HTTP {})", r.status)));
        }
        Ok(r.body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn serve_once(reply: &'static [u8]) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            // read the whole request (headers + Content-Length body) so closing never resets the connection
            let mut got = vec![];
            let mut buf = [0u8; 4096];
            loop {
                let n = c.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
                if let Some(he) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&got[..he]).to_ascii_lowercase();
                    let cl = head.lines().find_map(|l| l.strip_prefix("content-length:")).map(|v| v.trim().parse::<usize>().unwrap()).unwrap_or(0);
                    if got.len() >= he + 4 + cl {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            c.write_all(reply).unwrap();
        });
        port
    }

    #[test]
    fn a_guest_that_does_not_answer_in_time_is_a_timeout_not_eagain() {
        // the raw std behavior: a read past SO_RCVTIMEO is EAGAIN ("Resource temporarily unavailable (os error 11)")
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let held = std::thread::spawn(move || {
            let mut v = vec![];
            for _ in 0..2 {
                v.push(l.accept().unwrap().0); // accept, never answer
            }
            std::thread::sleep(Duration::from_secs(2));
        });
        let mut raw = TcpStream::connect(("127.0.0.1", port)).unwrap();
        raw.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let e = raw.read(&mut [0u8; 8]).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EAGAIN));
        assert!(e.to_string().contains("os error 11"), "{e}");
        // the guest client names it
        let g = Guest::new(port, Duration::from_millis(300));
        let t0 = std::time::Instant::now();
        let e = g.sh("ls -A ~").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(e.to_string().contains("did not answer POST /execute within 0.3 s"), "{e}");
        assert!(t0.elapsed() < Duration::from_secs(2));
        held.join().unwrap();
    }

    #[test]
    fn form_bodies_are_percent_encoded_and_replies_are_capped() {
        assert_eq!(form_escape("/home/user/a b&c=d+é.txt"), "/home/user/a%20b%26c%3Dd%2B%C3%A9.txt");
        let p = serve_once(b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nbytes");
        let r = Guest::new(p, Duration::from_secs(2)).post_form("/file", &[("file_path", "/x y")], 1 << 20).unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"bytes"[..]));
        let p = serve_once(b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nbytes");
        let e = Guest::new(p, Duration::from_secs(2)).post_form("/file", &[("file_path", "/x")], 10).unwrap_err();
        assert!(e.to_string().contains("larger than 10 bytes"), "{e}");
    }

    #[test]
    fn content_length_and_chunked_bodies() {
        let r = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nLinux").unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"Linux"[..]));
        let c = parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nLin\r\n2\r\nux\r\n0\r\n\r\n").unwrap();
        assert_eq!(c.body, b"Linux");
    }

    #[test]
    fn platform_and_execute_against_a_fake_server() {
        let p = serve_once(b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\nLinux");
        assert_eq!(Guest::new(p, Duration::from_secs(2)).platform().unwrap(), "Linux");
        let p = serve_once(b"HTTP/1.0 200 OK\r\n\r\n{\"status\": \"success\", \"output\": \"a\\nb\\n\", \"error\": \"\", \"returncode\": 0}");
        assert_eq!(Guest::new(p, Duration::from_secs(2)).sh("ls").unwrap(), "a\nb\n");
        let p = serve_once(b"HTTP/1.0 200 OK\r\n\r\n{\"status\": \"success\", \"output\": \"\", \"error\": \"no\", \"returncode\": 2}");
        assert!(Guest::new(p, Duration::from_secs(2)).sh("false").is_err());
    }
}
