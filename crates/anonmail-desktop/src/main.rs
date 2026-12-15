#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use anonmail_desktop::{
    bridge::HeadlessBridgeServer,
    controller::DesktopController,
    rpc::{DesktopRpcRequest, EmptyParams},
};
use clap::Parser;
use std::{net::SocketAddr, path::PathBuf};
use tokio::sync::watch;

#[derive(Parser)]
#[command(
    name = "anonmail-desktop",
    version,
    about = "AnonMail cross-platform NMEP/1 desktop client and authenticated loopback inspection bridge"
)]
struct Cli {
    /// Serve desktop static assets and authenticated POST /api/rpc over a loopback HTTP/1.1 socket
    #[arg(long)]
    headless_bridge: Option<SocketAddr>,
    /// Write the per-launch headless bridge bearer token to a 0600 file instead of printing it
    #[arg(long)]
    bridge_token_file: Option<PathBuf>,
    /// Path to built frontend assets directory (default: desktop/dist)
    #[arg(long)]
    dist_dir: Option<PathBuf>,
}

fn resolve_dist_dir(explicit: Option<PathBuf>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p);
    }
    let candidates = [
        PathBuf::from("desktop/dist"),
        PathBuf::from("../../desktop/dist"),
    ];
    candidates.into_iter().find(|p| p.is_dir())
}

#[cfg(target_os = "linux")]
fn disable_core_dumps() {
    // SAFETY: prctl(PR_SET_DUMPABLE, 0) sets a process-wide kernel flag taking integer args.
    unsafe {
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn disable_core_dumps() {
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit(RLIMIT_CORE, &zero) disables core dumps on Unix.
    unsafe {
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero);
    }
}

#[cfg(not(unix))]
fn disable_core_dumps() {}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn main() {
    disable_core_dumps();
    let cli = Cli::parse();
    let controller = DesktopController::new();

    if let Some(bind_addr) = cli.headless_bridge {
        let rt = tokio::runtime::Runtime::new().expect("failed creating tokio runtime");
        let dist_dir = resolve_dist_dir(cli.dist_dir);
        let token_file = cli.bridge_token_file;
        let exit_res = rt.block_on(async move {
            let server =
                HeadlessBridgeServer::bind(bind_addr, controller.clone(), dist_dir).await?;
            let bound = server.local_addr();
            println!("AnonMail headless bridge listening on http://{bound}");
            if let Some(ref path) = token_file {
                server.write_token_file(path)?;
                println!(
                    "Headless bridge bearer token written (0600) to {}",
                    path.display()
                );
            } else {
                eprintln!("Headless bridge bearer token: {}", server.auth_token());
            }

            let (shut_tx, shut_rx) = watch::channel(false);
            let run_task = tokio::spawn(async move {
                let _ = server.run(shut_rx).await;
            });

            wait_for_shutdown_signal().await;
            let _ = shut_tx.send(true);
            let _ = run_task.await;
            let _ = controller
                .handle(DesktopRpcRequest::LockVault(EmptyParams {}))
                .await;
            if let Some(ref path) = token_file {
                let _ = std::fs::remove_file(path);
            }
            Ok::<(), String>(())
        });
        if let Err(err) = exit_res {
            eprintln!("headless bridge error: {err}");
            std::process::exit(1);
        }
        return;
    }

    let exit_ctrl = controller.clone();
    let app = tauri::Builder::default()
        .manage(controller)
        .invoke_handler(tauri::generate_handler![
            anonmail_desktop::controller::desktop_rpc
        ])
        .build(tauri::generate_context!())
        .expect("failed building AnonMail Tauri application");

    app.run(move |_app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            let ctrl = exit_ctrl.clone();
            tauri::async_runtime::block_on(async move {
                let _ = ctrl
                    .handle(DesktopRpcRequest::LockVault(EmptyParams {}))
                    .await;
            });
        }
    });
}
