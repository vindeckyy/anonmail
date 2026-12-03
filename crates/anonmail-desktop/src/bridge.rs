use crate::controller::DesktopController;
use crate::rpc::{DesktopRpcRequest, DesktopRpcResponse, ErrorDto};
use anonmail_airlock::ensure_loopback;
use std::{
    net::SocketAddr,
    path::{Component, Path, PathBuf},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_RPC_BODY_BYTES: usize = 16 * 1024 * 1024;

pub struct HeadlessBridgeServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    controller: DesktopController,
    dist_dir: Option<PathBuf>,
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
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> Result<(), String> {
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                acc = self.listener.accept() => {
                    let (stream, peer) = acc.map_err(|e| e.to_string())?;
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    let ctrl = self.controller.clone();
                    let dist = self.dist_dir.clone();
                    tokio::spawn(async move {
                        let _ = handle_http_conn(stream, ctrl, dist).await;
                    });
                }
            }
        }
        Ok(())
    }
}

async fn handle_http_conn(
    mut stream: TcpStream,
    controller: DesktopController,
    dist_dir: Option<PathBuf>,
) -> Result<(), std::io::Error> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await?;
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
            )
            .await?;
            return Ok(());
        }
    }

    let hdr_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = hdr_text.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/");

    let mut content_len = 0usize;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("Content-Length") {
                content_len = val.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    if content_len > MAX_RPC_BODY_BYTES {
        write_response(
            &mut stream,
            413,
            "application/json",
            br#"{"kind":"error","data":{"message":"RPC payload exceeds 16 MiB limit"}}"#,
        )
        .await?;
        return Ok(());
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    match (method, path) {
        ("OPTIONS", "/api/rpc") => {
            write_response(&mut stream, 204, "text/plain", b"").await?;
        }
        ("POST", "/api/rpc") => {
            let (status, resp) = dispatch_rpc_json(&controller, &body).await;
            let json = serde_json::to_vec(&resp).unwrap_or_else(|_| {
                br#"{"kind":"error","data":{"message":"failed encoding RPC response"}}"#.to_vec()
            });
            write_response(
                &mut stream,
                status,
                "application/json; charset=utf-8",
                &json,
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
            )
            .await?;
        }
    }
    Ok(())
}

async fn dispatch_rpc_json(
    controller: &DesktopController,
    body: &[u8],
) -> (u16, DesktopRpcResponse) {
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

    let req: DesktopRpcRequest = match serde_json::from_value(value) {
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
                write_response(stream, 403, "text/plain; charset=utf-8", b"Forbidden").await?;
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
                        write_response(stream, 404, "text/plain; charset=utf-8", b"Not Found")
                            .await?;
                        return Ok(());
                    }
                }
            } else {
                write_response(stream, 404, "text/plain; charset=utf-8", b"Not Found").await?;
                return Ok(());
            }
        }
    };

    let bytes = match tokio::fs::read(&target_file).await {
        Ok(b) => b,
        Err(_) => {
            write_response(stream, 404, "text/plain; charset=utf-8", b"Not Found").await?;
            return Ok(());
        }
    };
    let mime = mime_type_for_path(&target_file);
    write_response(stream, 200, mime, &bytes).await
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
) -> Result<(), std::io::Error> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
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
