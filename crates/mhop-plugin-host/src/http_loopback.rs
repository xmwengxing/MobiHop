//! P2-1 ①: narrow loopback HTTP transport used by `host.http-request`.
//!
//! This is deliberately not a general HTTP client. It accepts only cleartext
//! `http` to a literal loopback address or `localhost`, never resolves DNS,
//! never follows redirects, never uses a proxy, and caps every length it reads.
//! Keeping the parser here (rather than in the Wasmtime binding) makes the
//! security boundary testable without a guest.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

use base64::Engine as _;
use serde::Deserialize;

use crate::{HostHttpRequest, HostHttpResponse};

const MAX_REQUEST_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_HEADER_VALUE_BYTES: usize = 4 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Methods the host is willing to send. `CONNECT`, `TRACE` and extension
/// methods are excluded so this surface cannot be turned into a tunnel.
const ALLOWED_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];

const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "proxy-connection",
    "upgrade",
    "keep-alive",
    "te",
    "trailer",
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireRequest {
    method: String,
    url: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body_base64: String,
}

/// Parse and normalize a guest-supplied request JSON object.
///
/// Any failure is `-3` (invalid argument); the caller audits without echoing
/// the URL or headers.
pub fn parse_request(raw: &str) -> Result<HostHttpRequest, i32> {
    if raw.is_empty() || raw.len() > MAX_REQUEST_JSON_BYTES {
        return Err(crate::HOST_STATUS_INVALID_ARGUMENT);
    }
    let wire: WireRequest =
        serde_json::from_str(raw).map_err(|_| crate::HOST_STATUS_INVALID_ARGUMENT)?;
    let method = wire.method.to_ascii_uppercase();
    if !ALLOWED_METHODS.contains(&method.as_str()) {
        return Err(crate::HOST_STATUS_INVALID_ARGUMENT);
    }
    let url = validate_url(&wire.url)?;
    let headers = validate_headers(wire.headers)?;
    let body = if wire.body_base64.is_empty() {
        Vec::new()
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(wire.body_base64.as_bytes())
            .map_err(|_| crate::HOST_STATUS_INVALID_ARGUMENT)?
    };
    if body.len() > MAX_REQUEST_BODY_BYTES {
        return Err(crate::HOST_STATUS_INVALID_ARGUMENT);
    }
    Ok(HostHttpRequest {
        method,
        url,
        headers,
        body,
    })
}

fn validate_url(raw: &str) -> Result<String, i32> {
    let parsed = url::Url::parse(raw).map_err(|_| crate::HOST_STATUS_INVALID_ARGUMENT)?;
    if parsed.scheme() != "http"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(crate::HOST_STATUS_INVALID_ARGUMENT);
    }
    let host = parsed
        .host_str()
        .ok_or(crate::HOST_STATUS_INVALID_ARGUMENT)?;
    // `url::Url::host_str()` keeps IPv6 brackets; `IpAddr` parsing does not.
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let loopback = if host.eq_ignore_ascii_case("localhost") {
        true
    } else {
        host.parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
    };
    if !loopback || parsed.port() == Some(0) {
        return Err(crate::HOST_STATUS_INVALID_ARGUMENT);
    }
    Ok(parsed.to_string())
}

fn validate_headers(input: BTreeMap<String, String>) -> Result<BTreeMap<String, String>, i32> {
    if input.len() > MAX_HEADERS {
        return Err(crate::HOST_STATUS_INVALID_ARGUMENT);
    }
    let mut headers = BTreeMap::new();
    for (raw_name, value) in input {
        let name = raw_name.trim().to_ascii_lowercase();
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || FORBIDDEN_HEADERS.contains(&name.as_str())
        {
            return Err(crate::HOST_STATUS_INVALID_ARGUMENT);
        }
        let value = value.trim();
        // 只放行可打印字符与 HTAB：其余 C0 控制字符（\x01..\x1f，CR/LF 已在其中）
        // 与 DEL（0x7f）一律拒绝，避免把任何控制序列带进对端 HTTP 解析器。
        if value.len() > MAX_HEADER_VALUE_BYTES
            || value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(crate::HOST_STATUS_INVALID_ARGUMENT);
        }
        headers.insert(name, value.to_string());
    }
    Ok(headers)
}

/// Send one already-validated request. Failure is a backend error, not a
/// permission error; the policy layer chooses the guest-visible status.
#[cfg_attr(not(feature = "host-bridge"), allow(dead_code))]
pub fn send(request: &HostHttpRequest) -> Result<HostHttpResponse, String> {
    let parsed = url::Url::parse(&request.url).map_err(|e| format!("invalid url: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "url has no host".to_string())?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "url has no port".to_string())?;
    let mut stream = connect_loopback(host, port)?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| e.to_string())?;

    let mut target = parsed.path().to_string();
    if target.is_empty() {
        target.push('/');
    }
    if let Some(query) = parsed.query() {
        target.push('?');
        target.push_str(query);
    }
    let host_header = if port == 80 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };

    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        request.method, target, host_header
    );
    for (name, value) in &request.headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    if !request.body.is_empty() || matches!(request.method.as_str(), "POST" | "PUT" | "PATCH") {
        head.push_str(&format!("Content-Length: {}\r\n", request.body.len()));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(&request.body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("write request: {e}"))?;

    let mut reader = BufReader::new(stream);
    let (status, headers) = read_response_head(&mut reader)?;
    let body = read_response_body(&mut reader, status, &headers, &request.method)?;
    Ok(HostHttpResponse {
        status,
        headers,
        body,
    })
}

fn connect_loopback(host: &str, port: u16) -> Result<TcpStream, String> {
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let mut candidates = Vec::new();
    if host.eq_ignore_ascii_case("localhost") {
        candidates.push(SocketAddr::from(([127, 0, 0, 1], port)));
        candidates.push(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port)));
    } else {
        let ip: IpAddr = host.parse().map_err(|_| "host is not an IP".to_string())?;
        if !ip.is_loopback() {
            return Err("host is not loopback".into());
        }
        candidates.push(SocketAddr::new(ip, port));
    }
    let mut last = String::from("no loopback address");
    for address in candidates {
        match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = format!("connect {address}: {error}"),
        }
    }
    Err(last)
}

fn read_response_head(
    reader: &mut impl BufRead,
) -> Result<(u16, BTreeMap<String, String>), String> {
    let mut total = 0usize;
    loop {
        let status_line =
            read_line(reader, &mut total)?.ok_or_else(|| "empty response".to_string())?;
        let mut parts = status_line.split_whitespace();
        let version = parts.next().unwrap_or_default();
        let status = parts
            .next()
            .ok_or_else(|| "malformed status line".to_string())?
            .parse::<u16>()
            .map_err(|_| "malformed status code".to_string())?;
        if !version.starts_with("HTTP/1.") {
            return Err("unsupported HTTP version".into());
        }
        let mut headers = BTreeMap::new();
        loop {
            let line =
                read_line(reader, &mut total)?.ok_or_else(|| "truncated headers".to_string())?;
            if line == "\r\n" || line == "\n" {
                break;
            }
            if headers.len() >= MAX_HEADERS {
                return Err("too many response headers".into());
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| "malformed response header".to_string())?;
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            if name.is_empty() {
                return Err("empty response header name".into());
            }
            headers.insert(name, value);
        }
        // 1xx is informational; keep reading until the final response.
        if (100..200).contains(&status) {
            continue;
        }
        if total > MAX_HEADER_BYTES {
            return Err("response headers too large".into());
        }
        return Ok((status, headers));
    }
}

fn read_response_body(
    reader: &mut impl BufRead,
    status: u16,
    headers: &BTreeMap<String, String>,
    method: &str,
) -> Result<Vec<u8>, String> {
    if method == "HEAD" || status == 204 || status == 304 {
        return Ok(Vec::new());
    }
    if headers
        .get("transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
    {
        return read_chunked(reader);
    }
    if let Some(length) = headers.get("content-length") {
        let length = length
            .parse::<usize>()
            .map_err(|_| "invalid content-length".to_string())?;
        if length > MAX_RESPONSE_BODY_BYTES {
            return Err("response body too large".into());
        }
        let mut body = vec![0u8; length];
        reader
            .read_exact(&mut body)
            .map_err(|e| format!("read response body: {e}"))?;
        return Ok(body);
    }
    let mut body = Vec::new();
    reader
        .by_ref()
        .take((MAX_RESPONSE_BODY_BYTES + 1) as u64)
        .read_to_end(&mut body)
        .map_err(|e| format!("read response body: {e}"))?;
    if body.len() > MAX_RESPONSE_BODY_BYTES {
        return Err("response body too large".into());
    }
    Ok(body)
}

fn read_chunked(reader: &mut impl BufRead) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    let mut total = 0usize;
    loop {
        let line =
            read_line(reader, &mut total)?.ok_or_else(|| "truncated chunk header".to_string())?;
        let size_text = line.trim().split(';').next().unwrap_or_default();
        let size =
            usize::from_str_radix(size_text, 16).map_err(|_| "invalid chunk size".to_string())?;
        if size == 0 {
            // Consume trailers up to the blank line.
            loop {
                let trailer = read_line(reader, &mut total)?
                    .ok_or_else(|| "truncated trailers".to_string())?;
                if trailer == "\r\n" || trailer == "\n" {
                    break;
                }
                if total > MAX_HEADER_BYTES {
                    return Err("trailers too large".into());
                }
            }
            return Ok(body);
        }
        if body.len().saturating_add(size) > MAX_RESPONSE_BODY_BYTES {
            return Err("response body too large".into());
        }
        let start = body.len();
        body.resize(start + size, 0);
        reader
            .read_exact(&mut body[start..])
            .map_err(|e| format!("read chunk: {e}"))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| format!("read chunk terminator: {e}"))?;
        if crlf != *b"\r\n" {
            return Err("malformed chunk terminator".into());
        }
    }
}

fn read_line(reader: &mut impl BufRead, total: &mut usize) -> Result<Option<String>, String> {
    let mut buffer = Vec::new();
    let read = reader
        .by_ref()
        .take(MAX_HEADER_LINE_BYTES as u64)
        .read_until(b'\n', &mut buffer)
        .map_err(|e| format!("read response line: {e}"))?;
    if read == 0 {
        return Ok(None);
    }
    *total = total.saturating_add(read);
    if *total > MAX_HEADER_BYTES {
        return Err("response headers too large".into());
    }
    if buffer.last() != Some(&b'\n') {
        return Err("response line too long".into());
    }
    String::from_utf8(buffer)
        .map(Some)
        .map_err(|_| "response line is not UTF-8".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn request(method: &str, url: &str) -> String {
        serde_json::json!({
            "method": method,
            "url": url,
            "headers": {"authorization": "Basic abc", "content-type": "application/json"},
            "bodyBase64": base64::engine::general_purpose::STANDARD.encode(b"{}"),
        })
        .to_string()
    }

    #[test]
    fn accepts_literal_loopback_and_localhost_only() {
        for url in [
            "http://127.0.0.1:4096/api/info",
            "http://[::1]:4096/api/info",
            "http://localhost:4096/api/info",
        ] {
            let parsed = parse_request(&request("POST", url)).unwrap();
            assert_eq!(parsed.method, "POST");
            assert_eq!(parsed.body, b"{}");
        }
        for url in [
            "https://127.0.0.1:4096/",
            "http://example.com/",
            "http://localhost.evil/",
            "http://user:pass@127.0.0.1:4096/",
            "http://127.0.0.1:0/",
            "http://127.0.0.1:4096/#fragment",
        ] {
            assert_eq!(
                parse_request(&request("GET", url)),
                Err(crate::HOST_STATUS_INVALID_ARGUMENT),
                "{url}"
            );
        }
    }

    #[test]
    fn rejects_crlf_and_transport_headers() {
        for header in ["host", "content-length", "transfer-encoding"] {
            let raw = serde_json::json!({
                "method": "GET",
                "url": "http://127.0.0.1:1/",
                "headers": {header: "x"},
            })
            .to_string();
            assert_eq!(
                parse_request(&raw),
                Err(crate::HOST_STATUS_INVALID_ARGUMENT),
                "{header}"
            );
        }
        let raw = serde_json::json!({
            "method": "GET",
            "url": "http://127.0.0.1:1/",
            "headers": {"x-test": "a\r\nInjected: 1"},
        })
        .to_string();
        assert_eq!(
            parse_request(&raw),
            Err(crate::HOST_STATUS_INVALID_ARGUMENT)
        );
        // 除 CR/LF/NUL 外的控制字符（垂直制表、ESC、DEL）同样必须拒绝。
        for bad in ["a\u{0b}b", "a\u{1b}b", "a\u{7f}b"] {
            let raw = serde_json::json!({
                "method": "GET",
                "url": "http://127.0.0.1:1/",
                "headers": {"x-test": bad},
            })
            .to_string();
            assert_eq!(
                parse_request(&raw),
                Err(crate::HOST_STATUS_INVALID_ARGUMENT),
                "{bad:?}"
            );
        }
        // HTAB 是 RFC 9110 允许的字段值字符，不能被误伤。
        let raw = serde_json::json!({
            "method": "GET",
            "url": "http://127.0.0.1:1/",
            "headers": {"x-test": "a\tb"},
        })
        .to_string();
        assert!(parse_request(&raw).is_ok());
    }

    #[test]
    fn sends_one_request_and_bounds_the_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = Vec::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
                request.extend_from_slice(line.as_bytes());
            }
            assert!(String::from_utf8_lossy(&request).contains("GET /api/info HTTP/1.1"));
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}",
                )
                .unwrap();
        });
        let parsed = parse_request(
            &serde_json::json!({
                "method": "GET",
                "url": format!("http://127.0.0.1:{}/api/info", address.port()),
                "headers": {"authorization": "Basic abc"},
            })
            .to_string(),
        )
        .unwrap();
        let response = send(&parsed).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"{\"ok\":true}");
        assert_eq!(
            response.headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        handle.join().unwrap();
    }

    #[test]
    fn decodes_chunked_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
            }
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
                )
                .unwrap();
        });
        let parsed = parse_request(
            &serde_json::json!({
                "method": "GET",
                "url": format!("http://127.0.0.1:{}/", address.port()),
            })
            .to_string(),
        )
        .unwrap();
        let response = send(&parsed).unwrap();
        assert_eq!(response.body, b"abcde");
        handle.join().unwrap();
    }
}
