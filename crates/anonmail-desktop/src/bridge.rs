use crate::controller::DesktopController;
use crate::rpc::{hex_encode, DesktopRpcRequest, DesktopRpcResponse, ErrorDto};
use anonmail_airlock::ensure_loopback;
use rand_core::{OsRng, RngCore};
use std::{
    fs::OpenOptions,
    io::Write,
    net::SocketAddr,
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{watch, Semaphore},
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_RPC_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONCURRENT_CONNS: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const TOTAL_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

const BRIDGE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
    img-src 'self' data: blob:; connect-src 'self'; base-uri 'none'; form-action 'none'; \
    object-src 'none'; frame-ancestors 'none'";

pub struct HeadlessBridgeServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    controller: DesktopController,
    dist_dir: Option<PathBuf>,
    auth_token: Arc<Zeroizing<String>>,
    conn_limit: Arc<Semaphore>,
}

fn generate_bridge_token() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *bytes);
    Zeroizing::new(hex_encode(&*bytes))
}

fn ct_eq_token(candidate: &str, expected: &str) -> bool {
    let a = candidate.as_bytes();
    let b = expected.as_bytes();
    if b.is_empty() {
        return false;
    }
    let len_eq = (a.len() as u64).ct_eq(&(b.len() as u64));
    let mut diff = 0u8;
    for (idx, &eb) in b.iter().enumerate() {
        let cb = a.get(idx).copied().unwrap_or(0);
        diff |= cb ^ eb;
    }
    bool::from(len_eq & diff.ct_eq(&0u8))
}

fn is_valid_loopback_host(host: &str, port: u16) -> bool {
    let expected_v4 = format!("127.0.0.1:{port}");
    let expected_v6 = format!("[::1]:{port}");
    host.eq_ignore_ascii_case(&expected_v4) || host.eq_ignore_ascii_case(&expected_v6)
}

fn is_valid_loopback_origin(origin: &str, port: u16) -> bool {
    let expected_v4 = format!("http://127.0.0.1:{port}");
    let expected_v6 = format!("http://[::1]:{port}");
    origin.eq_ignore_ascii_case(&expected_v4) || origin.eq_ignore_ascii_case(&expected_v6)
}

fn is_valid_json_content_type(ct: &str) -> bool {
    let mut parts = ct.split(';');
    let media = parts.next().unwrap_or("").trim();
    if !media.eq_ignore_ascii_case("application/json") {
        return false;
    }
    for param in parts {
        let p = param.trim();
        if p.is_empty() {
            continue;
        }
        if !p.eq_ignore_ascii_case("charset=utf-8") && !p.eq_ignore_ascii_case("charset=\"utf-8\"")
        {
            return false;
        }
    }
    true
}

impl HeadlessBridgeServer {
    pub async fn bind(
        bind_addr: SocketAddr,
        controller: DesktopController,
        dist_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        ensure_loopback(bind_addr).map_err(|e| e.to_string())?;
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("failed binding headless bridge at {bind_addr}: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("failed reading bridge local addr: {e}"))?;
        let canonical_dist = dist_dir.and_then(|p| std::fs::canonicalize(p).ok());
        Ok(Self {
            listener,
            local_addr,
            controller,
            dist_dir: canonical_dist,
            auth_token: Arc::new(generate_bridge_token()),
            conn_limit: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn auth_token(&self) -> &str {
        self.auth_token.as_str()
    }

    pub fn write_token_file(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                #[cfg(unix)]
                let existed = parent.exists();
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed creating token directory: {e}"))?;
                #[cfg(unix)]
                if !existed {
                    let _ =
                        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
                }
            }
        }
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err("refusing to write bridge token to a symlink".to_string());
            }
            if !meta.file_type().is_file() {
                return Err("refusing to write bridge token to a non-regular file".to_string());
            }
        }
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts
            .open(path)
            .map_err(|e| format!("failed opening token file {}: {e}", path.display()))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("failed reading token file metadata: {e}"))?;
        if !meta.is_file() {
            return Err("refusing to write bridge token to a non-regular file".to_string());
        }
        #[cfg(unix)]
        {
            if meta.nlink() > 1 {
                return Err("refusing to write bridge token to a hardlinked file".to_string());
            }
            // SAFETY: libc::geteuid() is always safe to call on Unix.
            let uid = unsafe { libc::geteuid() };
            if meta.uid() != uid {
                return Err(
                    "refusing to write bridge token to file owned by another user".to_string(),
                );
            }
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("failed setting 0600 on token file: {e}"))?;
        }
        file.write_all(self.auth_token.as_bytes())
            .and_then(|_| file.write_all(b"\n"))
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("failed writing bridge token file: {e}"))
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> Result<(), String> {
        let mut active_conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                Some(_) = active_conns.join_next(), if !active_conns.is_empty() => {}
                acc = self.listener.accept() => {
                    let (stream, peer) = match acc {
                        Ok(pair) => pair,
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    let Ok(permit) = self.conn_limit.clone().try_acquire_owned() else {
                        continue;
                    };
                    let ctrl = self.controller.clone();
                    let dist = self.dist_dir.clone();
                    let token = self.auth_token.clone();
                    let bound_port = self.local_addr.port();
                    active_conns.spawn(async move {
                        let _permit = permit;
                        let _ = handle_http_conn(stream, bound_port, ctrl, dist, token).await;
                    });
                }
            }
        }
        active_conns.abort_all();
        while active_conns.join_next().await.is_some() {}
        Ok(())
    }
}

async fn read_with_deadline(
    stream: &mut TcpStream,
    tmp: &mut [u8],
    deadline: tokio::time::Instant,
) -> Result<Result<usize, std::io::Error>, ()> {
    let now = tokio::time::Instant::now();
    if now >= deadline {
        return Err(());
    }
    let remaining = (deadline - now).min(IO_TIMEOUT);
    tokio::time::timeout(remaining, stream.read(tmp))
        .await
        .map_err(|_| ())
}

async fn handle_http_conn(
    mut stream: TcpStream,
    bound_port: u16,
    controller: DesktopController,
    dist_dir: Option<PathBuf>,
    expected_token: Arc<Zeroizing<String>>,
) -> Result<(), std::io::Error> {
    let deadline = tokio::time::Instant::now() + TOTAL_REQUEST_TIMEOUT;
    let mut buf = Zeroizing::new(Vec::with_capacity(4096));
    let mut tmp = Zeroizing::new([0u8; 4096]);
    let header_end;
    loop {
        let n = match read_with_deadline(&mut stream, &mut *tmp, deadline).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(()) => {
                let _ = write_response(
                    &mut stream,
                    408,
                    "text/plain; charset=utf-8",
                    b"Request Timeout",
                    None,
                )
                .await;
                return Ok(());
            }
        };
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
            write_response(
                &mut stream,
                431,
                "text/plain; charset=utf-8",
                b"Headers too large",
                None,
            )
            .await?;
            return Ok(());
        }
    }

    let hdr_text = Zeroizing::new(String::from_utf8_lossy(&buf[..header_end]).into_owned());
    let mut lines = hdr_text.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/");

    let mut content_len: Option<usize> = None;
    let mut host_header: Option<String> = None;
    let mut origin_header: Option<String> = None;
    let mut sec_fetch_site: Option<String> = None;
    let mut content_type: Option<String> = None;
    let mut authorization: Option<Zeroizing<String>> = None;
    let mut custom_token: Option<Zeroizing<String>> = None;

    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let k = name.trim();
            let v = val.trim();
            if k.eq_ignore_ascii_case("Transfer-Encoding") {
                write_response(
                    &mut stream,
                    400,
                    "text/plain; charset=utf-8",
                    b"Transfer-Encoding not accepted",
                    None,
                )
                .await?;
                return Ok(());
            } else if k.eq_ignore_ascii_case("Content-Length") {
                if content_len.is_some() {
                    write_response(
                        &mut stream,
                        400,
                        "text/plain; charset=utf-8",
                        b"Duplicate Content-Length header",
                        None,
                    )
                    .await?;
                    return Ok(());
                }
                let Ok(parsed_len) = v.parse::<usize>() else {
                    write_response(
                        &mut stream,
                        400,
                        "text/plain; charset=utf-8",
                        b"Invalid Content-Length header",
                        None,
                    )
                    .await?;
                    return Ok(());
                };
                content_len = Some(parsed_len);
            } else if k.eq_ignore_ascii_case("Host") {
                if host_header.is_some() {
                    write_response(
                        &mut stream,
                        400,
                        "text/plain; charset=utf-8",
                        b"Duplicate Host header",
                        None,
                    )
                    .await?;
                    return Ok(());
                }
                host_header = Some(v.to_string());
            } else if k.eq_ignore_ascii_case("Origin") {
                origin_header = Some(v.to_string());
            } else if k.eq_ignore_ascii_case("Sec-Fetch-Site") {
                sec_fetch_site = Some(v.to_string());
            } else if k.eq_ignore_ascii_case("Content-Type") {
                content_type = Some(v.to_string());
            } else if k.eq_ignore_ascii_case("Authorization") {
                authorization = Some(Zeroizing::new(v.to_string()));
            } else if k.eq_ignore_ascii_case("X-AnonMail-Token") {
                custom_token = Some(Zeroizing::new(v.to_string()));
            }
        }
    }
    let content_len = content_len.unwrap_or(0);

    // Strict Host validation defeats DNS rebinding to 127.0.0.1 / [::1].
    match host_header.as_deref() {
        Some(h) if is_valid_loopback_host(h, bound_port) => {}
        _ => {
            write_response(
                &mut stream,
                403,
                "application/json; charset=utf-8",
                br#"{"kind":"error","data":{"message":"invalid or missing loopback Host header"}}"#,
                None,
            )
            .await?;
            return Ok(());
        }
    }

    if content_len > MAX_RPC_BODY_BYTES {
        write_response(
            &mut stream,
            413,
            "application/json; charset=utf-8",
            br#"{"kind":"error","data":{"message":"RPC payload exceeds 16 MiB limit"}}"#,
            None,
        )
        .await?;
        return Ok(());
    }

    let mut body = Zeroizing::new(buf[header_end + 4..].to_vec());
    while body.len() < content_len {
        let n = match read_with_deadline(&mut stream, &mut *tmp, deadline).await {
            Ok(Ok(0)) => {
                write_response(
                    &mut stream,
                    400,
                    "application/json; charset=utf-8",
                    br#"{"kind":"error","data":{"message":"truncated request body"}}"#,
                    None,
                )
                .await?;
                return Ok(());
            }
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(()) => {
                let _ = write_response(
                    &mut stream,
                    408,
                    "text/plain; charset=utf-8",
                    b"Request Body Timeout",
                    None,
                )
                .await;
                return Ok(());
            }
        };
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    if path == "/api/rpc" {
        if let Some(ref origin) = origin_header {
            if !is_valid_loopback_origin(origin, bound_port) {
                write_response(
                    &mut stream,
                    403,
                    "application/json; charset=utf-8",
                    br#"{"kind":"error","data":{"message":"cross-origin RPC request rejected"}}"#,
                    None,
                )
                .await?;
                return Ok(());
            }
        }
        if let Some(ref site) = sec_fetch_site {
            if !site.eq_ignore_ascii_case("same-origin") && !site.eq_ignore_ascii_case("none") {
                write_response(
                    &mut stream,
                    403,
                    "application/json; charset=utf-8",
                    br#"{"kind":"error","data":{"message":"cross-site Sec-Fetch-Site rejected"}}"#,
                    None,
                )
                .await?;
                return Ok(());
            }
        }
    }

    match (method, path) {
        ("POST", "/api/rpc") => {
            match content_type.as_deref() {
                Some(ct) if is_valid_json_content_type(ct) => {}
                _ => {
                    write_response(
                        &mut stream,
                        415,
                        "application/json; charset=utf-8",
                        br#"{"kind":"error","data":{"message":"Content-Type must be application/json"}}"#,
                        None,
                    )
                    .await?;
                    return Ok(());
                }
            }

            let supplied_token = authorization
                .as_deref()
                .map(String::as_str)
                .and_then(|v| {
                    let (scheme, tok) = v.split_once(' ')?;
                    if scheme.eq_ignore_ascii_case("Bearer") {
                        Some(tok.trim())
                    } else {
                        None
                    }
                })
                .or_else(|| custom_token.as_deref().map(String::as_str));

            let authed = supplied_token
                .map(|tok| ct_eq_token(tok, expected_token.as_str()))
                .unwrap_or(false);
            if !authed {
                write_response(
                    &mut stream,
                    401,
                    "application/json; charset=utf-8",
                    br#"{"kind":"error","data":{"message":"missing or invalid bearer authentication token"}}"#,
                    Some("WWW-Authenticate: Bearer realm=\"anonmail-desktop\"\r\n"),
                )
                .await?;
                return Ok(());
            }

            let (status, resp) = dispatch_rpc_json(&controller, &body).await;
            let json = Zeroizing::new(serde_json::to_vec(&resp).unwrap_or_else(|_| {
                br#"{"kind":"error","data":{"message":"failed encoding RPC response"}}"#.to_vec()
            }));
            write_response(
                &mut stream,
                status,
                "application/json; charset=utf-8",
                &json,
                None,
            )
            .await?;
        }
        ("GET", _) => {
            serve_static_asset(&mut stream, dist_dir.as_deref(), path).await?;
        }
        _ => {
            write_response(
                &mut stream,
                405,
                "text/plain; charset=utf-8",
                b"Method Not Allowed",
                None,
            )
            .await?;
        }
    }
    Ok(())
}

fn zeroize_json_value(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(arr) => {
            for item in arr {
                zeroize_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                zeroize_json_value(v);
            }
        }
        _ => {}
    }
}

async fn dispatch_rpc_json(
    controller: &DesktopController,
    body: &[u8],
) -> (u16, DesktopRpcResponse) {
    // Fast path: deserialize directly into DesktopRpcRequest without building an intermediate
    // serde_json::Value tree so passphrases/secrets live only in zeroized DTO structs.
    if let Ok(req) = serde_json::from_slice::<DesktopRpcRequest>(body) {
        return (200, controller.handle(req).await);
    }

    let mut value: serde_json::Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                DesktopRpcResponse::Error(ErrorDto {
                    message: format!("invalid JSON request: {e}"),
                }),
            );
        }
    };

    if let Some(obj) = value.as_object_mut() {
        let needs_empty_params = match obj.get("params") {
            None => true,
            Some(v) => v.is_null(),
        };
        if needs_empty_params {
            obj.insert(
                "params".to_string(),
                serde_json::Value::Object(serde_json::Map::new()),
            );
        }
    }

    let req_res: Result<DesktopRpcRequest, _> =
        <DesktopRpcRequest as serde::Deserialize>::deserialize(&value);
    zeroize_json_value(&mut value);
    let req = match req_res {
        Ok(r) => r,
        Err(e) => {
            return (
                400,
                DesktopRpcResponse::Error(ErrorDto {
                    message: format!("malformed RPC request: {e}"),
                }),
            );
        }
    };

    (200, controller.handle(req).await)
}

async fn serve_static_asset(
    stream: &mut TcpStream,
    dist_dir: Option<&Path>,
    req_path: &str,
) -> Result<(), std::io::Error> {
    let Some(root) = dist_dir else {
        write_response(
            stream,
            404,
            "text/plain; charset=utf-8",
            b"Frontend dist directory not found",
            None,
        )
        .await?;
        return Ok(());
    };

    let rel = req_path.trim_start_matches('/');
    let mut clean_rel = PathBuf::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(part) => clean_rel.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                write_response(stream, 403, "text/plain; charset=utf-8", b"Forbidden", None)
                    .await?;
                return Ok(());
            }
        }
    }

    let candidate = if clean_rel.as_os_str().is_empty() {
        root.join("index.html")
    } else {
        root.join(&clean_rel)
    };

    let target_file = match std::fs::canonicalize(&candidate) {
        Ok(p) if p.starts_with(root) && p.is_file() => p,
        _ => {
            if clean_rel.extension().is_none() {
                let fallback = root.join("index.html");
                match std::fs::canonicalize(&fallback) {
                    Ok(p) if p.starts_with(root) && p.is_file() => p,
                    _ => {
                        write_response(
                            stream,
                            404,
                            "text/plain; charset=utf-8",
                            b"Not Found",
                            None,
                        )
                        .await?;
                        return Ok(());
                    }
                }
            } else {
                write_response(stream, 404, "text/plain; charset=utf-8", b"Not Found", None)
                    .await?;
                return Ok(());
            }
        }
    };

    let bytes = match tokio::fs::read(&target_file).await {
        Ok(b) => b,
        Err(_) => {
            write_response(stream, 404, "text/plain; charset=utf-8", b"Not Found", None).await?;
            return Ok(());
        }
    };
    let mime = mime_type_for_path(&target_file);
    write_response(stream, 200, mime, &bytes, None).await
}

fn mime_type_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("json") => "application/json; charset=utf-8",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    extra_headers: Option<&str>,
) -> Result<(), std::io::Error> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    };
    let extra = extra_headers.unwrap_or("");
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Cache-Control: no-store\r\n\
         Content-Security-Policy: {BRIDGE_CSP}\r\n\
         X-Frame-Options: DENY\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         {extra}\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    Ok(())
}
