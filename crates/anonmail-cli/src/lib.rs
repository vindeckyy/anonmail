pub mod tui;

use anonmail_airlock::sanitizer::{
    is_active_attachment, sanitize_filename, scrub_jpeg_metadata, scrub_png_metadata,
    MAX_MIME_BYTES,
};
use anonmail_crypto::{
    pq_ratchet::{BilateralRatchet, PendingContactInvite},
    purb::{open_purb_chunk, plan_purb_chunks, seal_purb_chunk},
    DEFAULT_DOMAIN_BITS, DEFAULT_NUM_SLOTS,
};
use anonmail_daemon::{
    clearnet::{
        build_clearnet_beacon, parse_clearnet_recipient, ClearnetGatewayConfig,
        ClearnetGatewayServer,
    },
    engine::{
        send_control_request, AttachmentDto, ClearnetConfig, ControlRequest, ControlResponse,
        DaemonConfig, DaemonEngine, QuorumPairConfig, DEFAULT_BEACON_ROTATION_EPOCHS,
        DEFAULT_CLEARNET_HTTP_BIND, DEFAULT_EPOCH_MS,
    },
    quorum_server::{QuorumPeerHandle, QuorumPeerServer},
    wire::{
        decode_x25519_pubkey, format_pinned_endpoint, parse_pinned_endpoint, validate_static_pubkey,
    },
};
use anonmail_vault::{DeniableVault, KdfPreset, DEFAULT_BLOCKS_PER_PARTITION, MIN_PASSPHRASE_LEN};
use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use std::{
    fs::OpenOptions,
    io::{self, BufRead, IsTerminal, Read, Write},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

pub const ENV_PASSPHRASE: &str = "ANONMAIL_PASSPHRASE";
pub const ENV_OUTER_PASSPHRASE: &str = "ANONMAIL_OUTER_PASSPHRASE";
pub const ENV_INNER_PASSPHRASE: &str = "ANONMAIL_INNER_PASSPHRASE";
pub const ENV_AUTH_TOKEN: &str = "ANONMAIL_AUTH_TOKEN";
const MAX_SECRET_FILE_BYTES: u64 = 4096;
const MAX_SECRET_LINE_BYTES: usize = 4096;
const SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_secs(5);

pub const COLLOCATED_QUORUM_WARNING: &str =
    "SECURITY WARNING: Quorum Peer 0 and Peer 1 are collocated on the same host or process. \
     A single host compromise exposes both VDPF/PIR shares and removes 2-server metadata privacy. \
     Configure independent remote --quorum-pair operators for production use.";

#[derive(Parser, Debug)]
#[command(
    name = "anonmail",
    version,
    about = "AnonMail NMEP/1 locally hosted metadata-private email daemon, clearnet gateway, quorum node, and TUI"
)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Initialize a fixed-size headerless vault (passphrases supplied via TTY prompt, file, stdin, or env)
    Init {
        #[arg(long)]
        vault: PathBuf,
        /// Read primary/outer passphrase from a 0600-permission file
        #[arg(long, conflicts_with = "passphrase_stdin")]
        outer_pass_file: Option<PathBuf>,
        /// Read secondary/inner passphrase from a 0600-permission file
        #[arg(long, conflicts_with = "passphrase_stdin")]
        inner_pass_file: Option<PathBuf>,
        /// Read passphrase line(s) from stdin instead of an interactive TTY prompt
        #[arg(long)]
        passphrase_stdin: bool,
        /// Initialize a single-partition vault (no secondary passphrase)
        #[arg(long)]
        single_partition: bool,
        #[arg(long, default_value_t = DEFAULT_BLOCKS_PER_PARTITION)]
        blocks_per_partition: usize,
    },
    /// Run a single-command self-hosted clearnet node (embedded quorum pair + clearnet HTTP drop + daemon)
    Host {
        #[arg(long)]
        vault: PathBuf,
        /// Read vault passphrase from a 0600-permission file
        #[arg(long, conflicts_with = "passphrase_stdin")]
        passphrase_file: Option<PathBuf>,
        /// Read vault passphrase from stdin instead of an interactive TTY prompt
        #[arg(long)]
        passphrase_stdin: bool,
        #[arg(long)]
        handle: String,
        #[arg(long, default_value = DEFAULT_CLEARNET_HTTP_BIND)]
        http_bind: SocketAddr,
        #[arg(long, default_value = "")]
        public_url: String,
        /// Explicitly published public quorum endpoint URLs for the clearnet beacon JSON
        #[arg(long = "public-quorum-url")]
        public_quorum_urls: Vec<String>,
        /// Pinned remote quorum pair: <pair_id>,<peer0#pk=...>,<peer1#pk=...>
        #[arg(long = "quorum-pair")]
        quorum_pairs: Vec<String>,
        #[arg(long, default_value_t = DEFAULT_EPOCH_MS)]
        epoch_ms: u64,
        #[arg(long, default_value_t = DEFAULT_DOMAIN_BITS)]
        domain_bits: u8,
        /// Persist generated handle beacon record into the unlocked vault file
        #[arg(long)]
        persist_beacon: bool,
        #[arg(long, default_value_t = DEFAULT_BEACON_ROTATION_EPOCHS)]
        beacon_rotation_epochs: u64,
        /// Opt-in loopback SMTP airlock bind (requires generated auth token)
        #[arg(long)]
        smtp: Option<SocketAddr>,
        /// Opt-in loopback IMAP airlock bind (requires generated auth token)
        #[arg(long)]
        imap: Option<SocketAddr>,
        #[arg(long)]
        socks5: Option<SocketAddr>,
        #[arg(long, default_value = "127.0.0.1:0")]
        control_bind: SocketAddr,
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Run a volatile mlock()ed RAM-only Quorum Peer relay
    QuorumNode {
        #[arg(long)]
        listen: SocketAddr,
        /// Dedicated inter-peer Noise-KK sealing listener (default: same IP, ephemeral port)
        #[arg(long)]
        seal_listen: Option<SocketAddr>,
        #[arg(long)]
        peer_bit: u8,
        /// Partner peer seal endpoint (host:port#pk=<base64url>)
        #[arg(long, default_value = "")]
        pair_peer: String,
        /// Optional partner static X25519 public key (base64url) if not embedded in --pair-peer
        #[arg(long)]
        partner_pubkey: Option<String>,
        #[arg(long, default_value_t = DEFAULT_EPOCH_MS)]
        epoch_ms: u64,
        #[arg(long, default_value_t = DEFAULT_DOMAIN_BITS)]
        domain_bits: u8,
        #[arg(long, default_value_t = 32)]
        retention: usize,
        #[arg(long)]
        http_bind: Option<SocketAddr>,
        /// Allow slabs without mlock when RLIMIT_MEMLOCK is tight (default: fail closed)
        #[arg(long)]
        allow_swap: bool,
        /// Persist the transport static key here (0600) so pinned #pk= endpoints survive restarts
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    /// Run the local constant-rate epoch daemon and optional loopback SMTP/IMAP airlock
    Daemon {
        #[arg(long)]
        vault: PathBuf,
        /// Read vault passphrase from a 0600-permission file
        #[arg(long, conflicts_with = "passphrase_stdin")]
        passphrase_file: Option<PathBuf>,
        /// Read vault passphrase from stdin instead of an interactive TTY prompt
        #[arg(long)]
        passphrase_stdin: bool,
        /// Pinned remote quorum pair: <pair_id>,<peer0#pk=...>,<peer1#pk=...>
        #[arg(long = "quorum-pair", required = true)]
        quorum_pairs: Vec<String>,
        #[arg(long, default_value_t = DEFAULT_EPOCH_MS)]
        epoch_ms: u64,
        #[arg(long, default_value_t = DEFAULT_DOMAIN_BITS)]
        domain_bits: u8,
        /// Opt-in loopback SMTP airlock bind (requires generated auth token)
        #[arg(long)]
        smtp: Option<SocketAddr>,
        /// Opt-in loopback IMAP airlock bind (requires generated auth token)
        #[arg(long)]
        imap: Option<SocketAddr>,
        #[arg(long)]
        socks5: Option<SocketAddr>,
        #[arg(long)]
        handle: Option<String>,
        #[arg(long)]
        http_bind: Option<SocketAddr>,
        #[arg(long, default_value = "")]
        public_url: String,
        #[arg(long = "public-quorum-url")]
        public_quorum_urls: Vec<String>,
        #[arg(long)]
        persist_beacon: bool,
        #[arg(long, default_value_t = DEFAULT_BEACON_ROTATION_EPOCHS)]
        beacon_rotation_epochs: u64,
        #[arg(long, default_value = "127.0.0.1:0")]
        control_bind: SocketAddr,
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Remove a contact and drop its queued outbound work
    RemoveContact {
        petname: String,
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Rename a contact (the assembler scope follows the contact fingerprint)
    RenameContact {
        from: String,
        to: String,
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Generate a post-quantum contact invite URI (authenticated + expiring by default)
    Invite {
        #[arg(long)]
        petname: String,
        /// Require a 32-byte out-of-band authentication token (enabled by default)
        #[arg(long, conflicts_with = "unauthenticated")]
        authenticated: bool,
        /// Explicitly opt out of out-of-band authentication token protection
        #[arg(long, conflicts_with = "authenticated")]
        unauthenticated: bool,
        /// Invite expiry window in epochs (0 disables expiry; defaults to 2880 epochs)
        #[arg(long)]
        expires_epochs: Option<u64>,
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Accept an nmep1 invite URI or clearnet Email URL via the running daemon (honoring daemon --socks5)
    Accept {
        #[arg(long)]
        petname: String,
        /// Invite URI or clearnet URL (prefer --uri-file or --uri-stdin for private invites)
        #[arg(long, conflicts_with_all = ["uri_file", "uri_stdin"])]
        uri: Option<String>,
        /// Read invite URI or clearnet URL from a 0600-permission file
        #[arg(long, conflicts_with_all = ["uri", "uri_stdin"])]
        uri_file: Option<PathBuf>,
        /// Read invite URI (and optional 2nd line auth token) from stdin
        #[arg(long, conflicts_with_all = ["uri", "uri_file"])]
        uri_stdin: bool,
        /// 64-char hex auth token (avoid argv in shared environments; prefer --auth-token-file, --auth-token-stdin, or interactive prompt)
        #[arg(long, conflicts_with_all = ["auth_token_file", "auth_token_stdin"])]
        auth_token: Option<String>,
        /// Read 64-char hex out-of-band authentication token from a 0600-permission file
        #[arg(long, conflicts_with_all = ["auth_token", "auth_token_stdin"])]
        auth_token_file: Option<PathBuf>,
        /// Read 64-char hex out-of-band authentication token from stdin
        #[arg(long, conflicts_with_all = ["auth_token", "auth_token_file"])]
        auth_token_stdin: bool,
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// List quarantined unsolicited clearnet introductions awaiting review
    Intros {
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Approve a quarantined clearnet introduction and add the contact
    ApproveIntro {
        intro_id_hex: String,
        #[arg(long)]
        petname: Option<String>,
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Reject and discard a quarantined clearnet introduction
    RejectIntro {
        intro_id_hex: String,
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Display loopback SMTP and IMAP airlock credentials when airlocks are enabled
    AirlockCreds {
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Queue an encrypted email to a contact petname or clearnet Email URL
    Send {
        #[arg(long)]
        to: String,
        /// Message subject (omit to prompt interactively, or use --subject-stdin)
        #[arg(long, conflicts_with = "subject_stdin")]
        subject: Option<String>,
        /// Read subject line from stdin (line 1, before --body-stdin if both used)
        #[arg(long)]
        subject_stdin: bool,
        /// Message body (prefer --body-file or --body-stdin to avoid /proc/cmdline exposure)
        #[arg(long, conflicts_with_all = ["body_file", "body_stdin"])]
        body: Option<String>,
        /// Read message body UTF-8 text from a local file
        #[arg(long, conflicts_with_all = ["body", "body_stdin"])]
        body_file: Option<PathBuf>,
        /// Read message body UTF-8 text from stdin
        #[arg(long, conflicts_with_all = ["body", "body_file"])]
        body_stdin: bool,
        #[arg(long = "attach")]
        attachments: Vec<PathBuf>,
        #[arg(long)]
        burn_after_read: bool,
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// List decrypted messages stored in the unlocked vault
    Inbox {
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Read a message by 32-char hex ID (triggers burn-on-read unless --no-burn is passed)
    Read {
        id_hex: String,
        #[arg(long)]
        no_burn: bool,
        /// Safely export message attachments into this directory (0600, O_NOFOLLOW, no overwrite)
        #[arg(long)]
        save_attachments: Option<PathBuf>,
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Permanently shred a message's 4096-byte vault blocks with CSPRNG noise
    Burn {
        id_hex: String,
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Demonstrate mathematical designated-verifier authorship deniability locally
    VerifyDeniability,
    /// Query live daemon status and epoch counters
    Status {
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
    /// Open the interactive Ratatui terminal mail client
    Tui {
        #[arg(long)]
        control_file: Option<PathBuf>,
    },
}

pub fn default_control_file() -> PathBuf {
    let home = std::env::var_os("HOME").unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".anonmail").join("daemon.ctl")
}

pub fn resolve_control_file(opt: Option<PathBuf>) -> PathBuf {
    opt.unwrap_or_else(default_control_file)
}

pub fn collocated_marker_path(control_file: &Path) -> PathBuf {
    let mut name = control_file.as_os_str().to_os_string();
    name.push(".collocated");
    PathBuf::from(name)
}

fn write_collocated_marker(control_file: &Path, collocated: bool) {
    let marker = collocated_marker_path(control_file);
    if !collocated {
        let _ = std::fs::remove_file(&marker);
        return;
    }
    if let Some(parent) = marker.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    if let Ok(mut f) = opts.open(&marker) {
        let _ = f.write_all(b"1\n");
    }
}

pub fn parse_quorum_pair(spec: &str) -> anyhow::Result<QuorumPairConfig> {
    let parts: Vec<&str> = spec.split(',').collect();
    if parts.len() != 3 {
        bail!(
            "invalid --quorum-pair '{spec}': expected <pair_id>,<peer0_addr#pk=...>,<peer1_addr#pk=...>"
        );
    }
    let pair_id = parts[0].trim();
    if pair_id.is_empty() {
        bail!("invalid --quorum-pair '{spec}': pair_id must not be empty");
    }
    let (peer0_addr, peer0_pk_opt) = parse_pinned_endpoint(parts[1].trim())
        .with_context(|| format!("invalid peer0 endpoint in --quorum-pair '{spec}'"))?;
    let (peer1_addr, peer1_pk_opt) = parse_pinned_endpoint(parts[2].trim())
        .with_context(|| format!("invalid peer1 endpoint in --quorum-pair '{spec}'"))?;

    let peer0_pubkey = peer0_pk_opt.ok_or_else(|| {
        anyhow::anyhow!(
            "peer0 endpoint '{}' is missing pinned static key (#pk=<base64url> or ?pk=<base64url>)",
            parts[1].trim()
        )
    })?;
    let peer1_pubkey = peer1_pk_opt.ok_or_else(|| {
        anyhow::anyhow!(
            "peer1 endpoint '{}' is missing pinned static key (#pk=<base64url> or ?pk=<base64url>)",
            parts[2].trim()
        )
    })?;
    validate_static_pubkey(&peer0_pubkey)?;
    validate_static_pubkey(&peer1_pubkey)?;

    Ok(QuorumPairConfig {
        pair_id: pair_id.to_string(),
        peer0_addr,
        peer0_pubkey,
        peer1_addr,
        peer1_pubkey,
    })
}

fn extract_endpoint_host(endpoint: &str) -> String {
    let clean = parse_pinned_endpoint(endpoint)
        .map(|(addr, _)| addr)
        .unwrap_or_else(|_| endpoint.trim().to_string());
    let without_scheme = clean
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(&clean);
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest).to_ascii_lowercase()
    } else if let Some((host, _port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            authority.to_ascii_lowercase()
        } else {
            host.to_ascii_lowercase()
        }
    } else {
        authority.to_ascii_lowercase()
    }
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") || host.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        };
    }
    false
}

pub fn is_quorum_pair_collocated(pair: &QuorumPairConfig) -> bool {
    let h0 = extract_endpoint_host(&pair.peer0_addr);
    let h1 = extract_endpoint_host(&pair.peer1_addr);
    if h0.is_empty() || h1.is_empty() {
        return false;
    }
    if is_loopback_host(&h0) && is_loopback_host(&h1) {
        return true;
    }
    h0 == h1
}

pub fn has_collocated_quorum(pairs: &[QuorumPairConfig], embedded_local: bool) -> bool {
    embedded_local || pairs.iter().any(is_quorum_pair_collocated)
}

pub fn build_accept_control_request(
    petname: String,
    uri: String,
    auth_token: Option<String>,
) -> ControlRequest {
    match auth_token {
        Some(tok) if !tok.trim().is_empty() => ControlRequest::AcceptInviteWithToken {
            petname,
            uri,
            auth_token_hex: Some(tok.trim().to_string()),
        },
        _ => ControlRequest::AcceptInvite { petname, uri },
    }
}

pub fn read_passphrase_file(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(e) => {
            #[cfg(unix)]
            if e.raw_os_error() == Some(libc::ELOOP) {
                bail!(
                    "refusing symlink passphrase file {}; supply a regular 0600 file",
                    path.display()
                );
            }
            return Err(e)
                .with_context(|| format!("failed opening passphrase file {}", path.display()));
        }
    };

    let meta = file
        .metadata()
        .with_context(|| format!("failed inspecting passphrase file {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("passphrase path {} is not a regular file", path.display());
    }
    if meta.len() > MAX_SECRET_FILE_BYTES {
        bail!(
            "passphrase file {} exceeds {MAX_SECRET_FILE_BYTES}-byte limit",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        let expected_uid = unsafe { libc::geteuid() };
        if meta.uid() != expected_uid {
            bail!(
                "passphrase file {} is not owned by the current user",
                path.display()
            );
        }
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            bail!(
                "passphrase file {} has unsafe permissions {:04o}; require 0600 (chmod 600)",
                path.display(),
                mode
            );
        }
    }

    // Pre-size a single Zeroizing buffer to avoid reallocations leaving copies in freed heap.
    let mut bytes = Zeroizing::new(Vec::with_capacity((meta.len() as usize).saturating_add(1)));
    Read::by_ref(&mut file)
        .take(MAX_SECRET_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed reading passphrase file {}", path.display()))?;
    if bytes.len() as u64 > MAX_SECRET_FILE_BYTES {
        bail!(
            "passphrase file {} exceeds {MAX_SECRET_FILE_BYTES}-byte limit",
            path.display()
        );
    }
    let owned_bytes = std::mem::take(&mut *bytes);
    let mut raw =
        Zeroizing::new(String::from_utf8(owned_bytes).map_err(|_| {
            anyhow::anyhow!("passphrase file {} is not valid UTF-8", path.display())
        })?);
    trim_passphrase_in_place(&mut raw);
    if raw.is_empty() {
        bail!("passphrase file {} is empty", path.display());
    }
    Ok(raw)
}

fn trim_passphrase_in_place(buf: &mut String) {
    while buf.ends_with('\n') || buf.ends_with('\r') {
        buf.pop();
    }
}

pub fn read_passphrase_line<R: BufRead>(reader: &mut R) -> anyhow::Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::with_capacity(256));
    let mut limited = reader.take((MAX_SECRET_LINE_BYTES + 1) as u64);
    let n = limited.read_line(&mut line)?;
    if n == 0 {
        bail!("unexpected EOF while reading passphrase");
    }
    if line.len() > MAX_SECRET_LINE_BYTES {
        bail!("passphrase line exceeds {MAX_SECRET_LINE_BYTES}-byte limit");
    }
    trim_passphrase_in_place(&mut line);
    if line.is_empty() {
        bail!("passphrase must not be empty");
    }
    Ok(line)
}

#[cfg(unix)]
struct TermiosEchoGuard {
    fd: libc::c_int,
    original: libc::termios,
}

#[cfg(unix)]
impl Drop for TermiosEchoGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
        }
    }
}

#[cfg(unix)]
fn prompt_passphrase_tty(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    use std::os::unix::io::AsRawFd;

    let tty_file = OpenOptions::new().read(true).write(true).open("/dev/tty");
    let (fd, mut reader_box): (libc::c_int, Box<dyn BufRead>) = match tty_file {
        Ok(f) => {
            let fd = f.as_raw_fd();
            (fd, Box::new(io::BufReader::new(f)))
        }
        Err(_) if io::stdin().is_terminal() => {
            let fd = io::stdin().as_raw_fd();
            (fd, Box::new(io::BufReader::new(io::stdin())))
        }
        Err(_) => {
            bail!(
                "no interactive TTY available; provide --passphrase-file (0600), --passphrase-stdin, or {ENV_PASSPHRASE}"
            );
        }
    };

    let mut original: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
        bail!(
            "cannot disable terminal echo; provide --passphrase-file (0600), --passphrase-stdin, or {ENV_PASSPHRASE}"
        );
    }
    let mut no_echo = original;
    no_echo.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &no_echo) } != 0 {
        bail!("failed disabling terminal echo for passphrase prompt");
    }
    let _guard = TermiosEchoGuard { fd, original };

    let mut stderr = io::stderr();
    write!(stderr, "{prompt}")?;
    stderr.flush()?;
    let pass = read_passphrase_line(&mut reader_box);
    writeln!(stderr)?;
    pass
}

#[cfg(not(unix))]
fn prompt_passphrase_tty(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    use crossterm::{
        event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
        terminal::{disable_raw_mode, enable_raw_mode},
    };

    struct RawModeGuard;
    impl Drop for RawModeGuard {
        fn drop(&mut self) {
            let _ = disable_raw_mode();
        }
    }

    if !io::stdin().is_terminal() {
        bail!(
            "no interactive TTY available; provide --passphrase-file, --passphrase-stdin, or {ENV_PASSPHRASE}"
        );
    }
    let mut stderr = io::stderr();
    write!(stderr, "{prompt}")?;
    stderr.flush()?;
    enable_raw_mode().context("failed disabling terminal echo for passphrase prompt")?;
    let _guard = RawModeGuard;

    let mut buf = Zeroizing::new(String::with_capacity(256));
    loop {
        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                writeln!(stderr)?;
                bail!("passphrase prompt cancelled");
            }
            match key.code {
                KeyCode::Enter => {
                    writeln!(stderr)?;
                    break;
                }
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    if buf.len() + c.len_utf8() <= MAX_SECRET_LINE_BYTES {
                        buf.push(c);
                    }
                }
                _ => {}
            }
        }
    }
    if buf.is_empty() {
        bail!("passphrase must not be empty");
    }
    Ok(buf)
}

pub fn resolve_single_passphrase(
    passphrase_file: Option<&Path>,
    passphrase_stdin: bool,
    env_var: &str,
    prompt: &str,
) -> anyhow::Result<Zeroizing<String>> {
    if let Some(path) = passphrase_file {
        return read_passphrase_file(path);
    }
    if passphrase_stdin {
        let mut stdin = io::stdin().lock();
        return read_passphrase_line(&mut stdin);
    }
    if let Ok(val) = std::env::var(env_var) {
        let mut z = Zeroizing::new(val);
        trim_passphrase_in_place(&mut z);
        if !z.is_empty() {
            return Ok(z);
        }
    }
    prompt_passphrase_tty(prompt)
}

fn resolve_init_single_with_confirm(
    passphrase_file: Option<&Path>,
    env_var: &str,
    prompt: &str,
    confirm_prompt: &str,
) -> anyhow::Result<Zeroizing<String>> {
    if let Some(path) = passphrase_file {
        return read_passphrase_file(path);
    }
    if let Ok(val) = std::env::var(env_var) {
        let mut z = Zeroizing::new(val);
        trim_passphrase_in_place(&mut z);
        if !z.is_empty() {
            return Ok(z);
        }
    }
    let first = prompt_passphrase_tty(prompt)?;
    let second = prompt_passphrase_tty(confirm_prompt)?;
    if first.as_str() != second.as_str() {
        bail!("passphrases did not match");
    }
    Ok(first)
}

fn validate_production_passphrase_len(label: &str, pass: &str) -> anyhow::Result<()> {
    if pass.chars().count() < MIN_PASSPHRASE_LEN {
        bail!(
            "{label} passphrase is too short: Production vaults require at least {MIN_PASSPHRASE_LEN} characters"
        );
    }
    Ok(())
}

pub fn resolve_init_passphrases(
    outer_file: Option<&Path>,
    inner_file: Option<&Path>,
    passphrase_stdin: bool,
    single_partition: bool,
) -> anyhow::Result<(Zeroizing<String>, Option<Zeroizing<String>>)> {
    if passphrase_stdin {
        if outer_file.is_some() || inner_file.is_some() {
            bail!(
                "--passphrase-stdin cannot be combined with --outer-pass-file or --inner-pass-file"
            );
        }
        let mut stdin = io::stdin().lock();
        let outer = read_passphrase_line(&mut stdin)
            .context("failed reading primary passphrase from stdin")?;
        if single_partition {
            return Ok((outer, None));
        }
        let inner = read_passphrase_line(&mut stdin)
            .context("failed reading secondary passphrase from stdin (expected 2 lines)")?;
        return Ok((outer, Some(inner)));
    }

    let outer = resolve_init_single_with_confirm(
        outer_file,
        ENV_OUTER_PASSPHRASE,
        "Primary vault passphrase: ",
        "Confirm primary vault passphrase: ",
    )?;
    if single_partition {
        return Ok((outer, None));
    }
    let inner = resolve_init_single_with_confirm(
        inner_file,
        ENV_INNER_PASSPHRASE,
        "Secondary vault passphrase: ",
        "Confirm secondary vault passphrase: ",
    )?;
    Ok((outer, Some(inner)))
}

fn read_bounded_utf8_file(path: &Path, max_bytes: usize) -> anyhow::Result<Zeroizing<String>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("failed opening file {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("failed inspecting file {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("path {} is not a regular file", path.display());
    }
    if meta.len() as usize > max_bytes {
        bail!(
            "file {} exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        );
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity((meta.len() as usize).saturating_add(1)));
    Read::by_ref(&mut file)
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed reading file {}", path.display()))?;
    if bytes.len() > max_bytes {
        bail!(
            "file {} exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        );
    }
    let owned = std::mem::take(&mut *bytes);
    Ok(Zeroizing::new(String::from_utf8(owned).map_err(|_| {
        anyhow::anyhow!("file {} is not valid UTF-8", path.display())
    })?))
}

fn read_bounded_stdin_utf8(max_bytes: usize) -> anyhow::Result<Zeroizing<String>> {
    let stdin = io::stdin();
    let mut bytes = Zeroizing::new(Vec::new());
    stdin
        .lock()
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut bytes)
        .context("failed reading message body from stdin")?;
    if bytes.len() > max_bytes {
        bail!("stdin input exceeds maximum allowed size ({max_bytes} bytes)");
    }
    let owned = std::mem::take(&mut *bytes);
    Ok(Zeroizing::new(String::from_utf8(owned).map_err(|_| {
        anyhow::anyhow!("stdin input is not valid UTF-8")
    })?))
}

pub fn prepare_cli_attachment(path: &Path, fallback_idx: usize) -> anyhow::Result<AttachmentDto> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(e) => {
            #[cfg(unix)]
            if e.raw_os_error() == Some(libc::ELOOP) {
                bail!(
                    "refusing symlink attachment {}; supply a regular file",
                    path.display()
                );
            }
            return Err(e).with_context(|| format!("failed opening attachment {}", path.display()));
        }
    };
    let meta = file
        .metadata()
        .with_context(|| format!("failed inspecting attachment {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("attachment path {} is not a regular file", path.display());
    }
    if meta.len() as usize > MAX_MIME_BYTES {
        bail!(
            "attachment {} exceeds maximum allowed size ({MAX_MIME_BYTES} bytes)",
            path.display()
        );
    }
    let mut raw = Vec::with_capacity(meta.len() as usize);
    Read::by_ref(&mut file)
        .take((MAX_MIME_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .with_context(|| format!("failed reading attachment {}", path.display()))?;
    if raw.len() > MAX_MIME_BYTES {
        bail!(
            "attachment {} exceeds maximum allowed size ({MAX_MIME_BYTES} bytes)",
            path.display()
        );
    }

    let raw_name = path.file_name().and_then(|s| s.to_str());
    let filename = sanitize_filename(raw_name, fallback_idx);
    let guessed_ct = if raw.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "image/jpeg"
    } else if raw.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else {
        "application/octet-stream"
    };
    if is_active_attachment(guessed_ct, raw_name.unwrap_or(&filename), &raw) {
        bail!(
            "refusing active/executable attachment '{}' (HTML/SVG/XML/script content is blocked by the airlock)",
            filename
        );
    }

    let (content_type, data) = if guessed_ct == "image/jpeg" {
        let cleaned = scrub_jpeg_metadata(&raw)
            .with_context(|| format!("failed scrubbing JPEG attachment {}", path.display()))?;
        ("image/jpeg".to_string(), cleaned)
    } else if guessed_ct == "image/png" {
        let cleaned = scrub_png_metadata(&raw)
            .with_context(|| format!("failed scrubbing PNG attachment {}", path.display()))?;
        ("image/png".to_string(), cleaned)
    } else {
        ("application/octet-stream".to_string(), raw)
    };
    Ok(AttachmentDto {
        filename,
        content_type,
        data,
    })
}

pub fn save_read_attachments(
    dir: &Path,
    attachments: &[AttachmentDto],
) -> anyhow::Result<Vec<PathBuf>> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            bail!(
                "refusing symlink or non-directory attachment export path {}",
                dir.display()
            );
        }
    } else {
        #[cfg(unix)]
        {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .with_context(|| format!("failed creating export directory {}", dir.display()))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("failed creating export directory {}", dir.display()))?;
        }
    }
    let canon_dir = std::fs::canonicalize(dir)
        .with_context(|| format!("failed resolving export directory {}", dir.display()))?;

    let mut saved = Vec::with_capacity(attachments.len());
    for (idx, att) in attachments.iter().enumerate() {
        let safe_name = sanitize_filename(Some(&att.filename), idx + 1);
        let (stem, ext) = match safe_name.rsplit_once('.') {
            Some((s, e)) if !s.is_empty() && !e.is_empty() => (s.to_string(), format!(".{e}")),
            _ => (safe_name.clone(), String::new()),
        };

        let mut attempt = 0usize;
        loop {
            let candidate_name = if attempt == 0 {
                format!("{stem}{ext}")
            } else {
                format!("{stem}-{attempt}{ext}")
            };
            let dest = canon_dir.join(&candidate_name);
            if dest.parent() != Some(canon_dir.as_path()) {
                bail!(
                    "refusing attachment export path outside {}",
                    canon_dir.display()
                );
            }
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            match opts.open(&dest) {
                Ok(mut f) => {
                    #[cfg(unix)]
                    {
                        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                    }
                    f.write_all(&att.data)?;
                    f.sync_all()?;
                    saved.push(dest);
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 10_000 => {
                    attempt += 1;
                }
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("failed saving attachment to {}", dest.display())
                    });
                }
            }
        }
    }
    Ok(saved)
}

async fn wait_for_ctrl_c(shut_tx: watch::Sender<bool>) {
    let _ = tokio::signal::ctrl_c().await;
    let _ = shut_tx.send(true);
}

async fn await_shutdown_handles(handles: Vec<JoinHandle<()>>) {
    for h in handles {
        let _ = tokio::time::timeout(SHUTDOWN_JOIN_TIMEOUT, h).await;
    }
}

pub async fn run_cli() -> anyhow::Result<()> {
    let cli = Cli::parse();
    execute_cli(cli).await
}

pub async fn execute_cli(cli: Cli) -> anyhow::Result<()> {
    match cli.cmd {
        Commands::Init {
            vault,
            outer_pass_file,
            inner_pass_file,
            passphrase_stdin,
            single_partition,
            blocks_per_partition,
        } => {
            if std::fs::symlink_metadata(&vault).is_ok() {
                bail!(
                    "refusing to overwrite existing file at {}; choose a new vault path",
                    vault.display()
                );
            }
            let (outer_pass, inner_pass_opt) = resolve_init_passphrases(
                outer_pass_file.as_deref(),
                inner_pass_file.as_deref(),
                passphrase_stdin,
                single_partition,
            )?;
            validate_production_passphrase_len("primary", &outer_pass)?;
            if let Some(inner_pass) = inner_pass_opt {
                validate_production_passphrase_len("secondary", &inner_pass)?;
                if outer_pass.as_str() == inner_pass.as_str() {
                    bail!("primary and secondary passphrases must differ");
                }
                DeniableVault::init(
                    &vault,
                    &outer_pass,
                    &inner_pass,
                    blocks_per_partition,
                    KdfPreset::Production,
                )
                .context("failed initializing vault")?;
            } else {
                DeniableVault::init_single_partition(
                    &vault,
                    &outer_pass,
                    blocks_per_partition,
                    KdfPreset::Production,
                )
                .context("failed initializing single-partition vault")?;
            }
            let byte_len = std::fs::metadata(&vault)?.len();
            println!(
                "Initialized headerless vault at {} ({byte_len} bytes, {blocks_per_partition} blocks/space, Production Argon2id KDF).",
                vault.display()
            );
        }

        Commands::QuorumNode {
            listen,
            seal_listen,
            peer_bit,
            pair_peer,
            partner_pubkey,
            epoch_ms,
            domain_bits,
            retention,
            http_bind,
            allow_swap,
            key_file,
        } => {
            anonmail_daemon::quorum_server::set_strict_slab_lock(!allow_swap);
            let seal_addr = seal_listen.unwrap_or_else(|| SocketAddr::new(listen.ip(), 0));
            let decoded_partner_pk = match partner_pubkey {
                Some(ref s) if !s.trim().is_empty() => Some(
                    decode_x25519_pubkey(s)
                        .context("invalid --partner-pubkey (expected base64url X25519 key)")?,
                ),
                _ => None,
            };
            let srv = QuorumPeerServer::bind_with_key_file(
                listen,
                seal_addr,
                peer_bit,
                pair_peer,
                decoded_partner_pk,
                epoch_ms,
                domain_bits,
                retention,
                key_file.as_deref(),
            )
            .await?;
            let addr = srv.local_addr();
            let bound_seal = srv.seal_local_addr();
            let pubkey = srv.transport_pub();
            let pinned_client = format_pinned_endpoint(&addr.to_string(), &pubkey);
            let pinned_seal = format_pinned_endpoint(&bound_seal.to_string(), &pubkey);
            let handle = srv.handle();
            let (shut_tx, shut_rx) = watch::channel(false);
            let mut handles: Vec<JoinHandle<()>> = Vec::new();

            if let Some(hb) = http_bind {
                // Bind listener first so ephemeral port 0 resolves before building URLs/beacon.
                let http_listener = TcpListener::bind(hb).await?;
                let actual_http = http_listener.local_addr()?;
                let (_, pub_placeholder) =
                    PendingContactInvite::generate_public_beacon(vec![], None)?;
                let gw_cfg = ClearnetGatewayConfig {
                    handle: "quorum".to_string(),
                    public_url: format!("http://{actual_http}/u/quorum"),
                    beacon: build_clearnet_beacon(
                        "quorum",
                        &format!("http://{actual_http}/u/quorum"),
                        &pub_placeholder,
                        vec![format_pinned_endpoint(
                            &format!("http://{actual_http}/nmep/v1/quorum"),
                            &pubkey,
                        )],
                        epoch_ms,
                        domain_bits,
                    )?,
                    quorum_endpoints: vec![],
                    hosted_quorum: Some(handle.clone()),
                    epoch_ms,
                    domain_bits,
                    socks5_proxy: None,
                    epoch_override: None,
                };
                let gw = ClearnetGatewayServer::from_listener(http_listener, gw_cfg)?;
                let pinned_http = format_pinned_endpoint(
                    &format!("http://{}/nmep/v1/quorum", gw.local_addr()),
                    &pubkey,
                );
                println!("Quorum Peer {peer_bit} active (volatile RAM only):");
                println!("  Client Noise-NK : {pinned_client}");
                println!("  Seal Noise-KK   : {pinned_seal}");
                println!("  HTTP Quorum     : {pinned_http}");
                let gw_shut = shut_rx.clone();
                handles.push(tokio::spawn(async move {
                    let _ = gw.run(gw_shut).await;
                }));
            } else {
                println!("Quorum Peer {peer_bit} active (volatile RAM only):");
                println!("  Client Noise-NK : {pinned_client}");
                println!("  Seal Noise-KK   : {pinned_seal}");
            }
            let snap = srv.subpoena_snapshot().await;
            if snap.strict_slab_lock {
                println!("  Slab locking    : strict (allocation fails closed without mlock)");
            } else {
                eprintln!(
                    "  WARNING         : strict slab locking disabled; slabs may be swapped to disk"
                );
            }

            let srv_shut = shut_rx.clone();
            handles.push(tokio::spawn(async move {
                let _ = srv.run(peer_bit == 0, srv_shut).await;
            }));
            wait_for_ctrl_c(shut_tx).await;
            await_shutdown_handles(handles).await;
        }

        Commands::Host {
            vault,
            passphrase_file,
            passphrase_stdin,
            handle,
            http_bind,
            public_url,
            public_quorum_urls,
            quorum_pairs,
            epoch_ms,
            domain_bits,
            persist_beacon,
            beacon_rotation_epochs,
            smtp,
            imap,
            socks5,
            control_bind,
            control_file,
        } => {
            let passphrase = resolve_single_passphrase(
                passphrase_file.as_deref(),
                passphrase_stdin,
                ENV_PASSPHRASE,
                "Vault passphrase: ",
            )?;
            let v = DeniableVault::open(&vault, &passphrase, KdfPreset::Production)
                .context("failed opening vault with supplied passphrase")?;
            drop(passphrase);

            let ctl_path = resolve_control_file(control_file);
            let (shut_tx, shut_rx) = watch::channel(false);
            let mut handles: Vec<JoinHandle<()>> = Vec::new();

            let mut pairs = Vec::new();
            for spec in &quorum_pairs {
                pairs.push(parse_quorum_pair(spec)?);
            }

            let embedded_local = pairs.is_empty();
            let hosted_quorum: Option<QuorumPeerHandle> = if embedded_local {
                let p1 = QuorumPeerServer::bind_with_seal_addr(
                    "127.0.0.1:0".parse().unwrap(),
                    "127.0.0.1:0".parse().unwrap(),
                    1,
                    String::new(),
                    None,
                    epoch_ms,
                    domain_bits,
                    32,
                )
                .await?;
                let p0 = QuorumPeerServer::bind_with_seal_addr(
                    "127.0.0.1:0".parse().unwrap(),
                    "127.0.0.1:0".parse().unwrap(),
                    0,
                    p1.seal_local_addr().to_string(),
                    Some(p1.transport_pub()),
                    epoch_ms,
                    domain_bits,
                    32,
                )
                .await?;
                p1.set_partner_peer(p0.seal_local_addr().to_string(), p0.transport_pub())
                    .await?;

                let p0_addr = p0.local_addr().to_string();
                let p0_pub = p0.transport_pub();
                let p1_addr = p1.local_addr().to_string();
                let p1_pub = p1.transport_pub();
                let p0_handle = p0.handle();

                let s1 = shut_rx.clone();
                handles.push(tokio::spawn(async move {
                    let _ = p1.run(false, s1).await;
                }));
                let s0 = shut_rx.clone();
                handles.push(tokio::spawn(async move {
                    let _ = p0.run(true, s0).await;
                }));

                pairs.push(QuorumPairConfig {
                    pair_id: "embedded-local".to_string(),
                    peer0_addr: p0_addr,
                    peer0_pubkey: p0_pub,
                    peer1_addr: p1_addr,
                    peer1_pubkey: p1_pub,
                });
                Some(p0_handle)
            } else {
                None
            };

            let collocated = has_collocated_quorum(&pairs, embedded_local);
            if collocated {
                eprintln!("{COLLOCATED_QUORUM_WARNING}");
            }

            let mut cfg = DaemonConfig::safe_defaults(pairs);
            cfg.epoch_ms = epoch_ms;
            cfg.domain_bits = domain_bits;
            cfg.socks5_proxy = socks5;
            cfg.smtp_bind = smtp;
            cfg.imap_bind = imap;
            cfg.control_bind = control_bind;
            cfg.control_file = Some(ctl_path.clone());
            cfg.clearnet = Some(ClearnetConfig {
                handle: handle.clone(),
                http_bind,
                public_url,
                public_quorum_urls,
                hosted_quorum,
                epoch_override: None,
                beacon_rotation_epochs,
                persist_beacon,
            });

            let engine = DaemonEngine::new(v, cfg, None).await?;
            write_collocated_marker(&ctl_path, collocated);

            let pub_url = engine.clearnet_public_url().unwrap_or_default();
            let gw_local = engine.clearnet_local_addr().unwrap();
            let parsed_info = parse_clearnet_recipient(&pub_url);
            println!("Self-hosted NMEP/1 Clearnet Node active:");
            println!("  Clearnet Email URL : {pub_url}");
            if let Some(info) = parsed_info {
                println!("  Email Alias        : {}", info.email_alias);
                println!("  Beacon JSON        : {}", info.beacon_url);
            }
            println!("  HTTP Listener      : http://{gw_local}");
            if let Some(s) = engine.smtp_local_addr() {
                println!(
                    "  SMTP Airlock       : {s} (auth required; run 'anonmail airlock-creds')"
                );
            }
            if let Some(i) = engine.imap_local_addr() {
                println!(
                    "  IMAP Airlock       : {i} (auth required; run 'anonmail airlock-creds')"
                );
            }
            println!("  Control File       : {}", ctl_path.display());

            let run_shut = shut_rx.clone();
            handles.push(tokio::spawn(async move {
                let _ = engine.run(run_shut).await;
            }));
            wait_for_ctrl_c(shut_tx).await;
            await_shutdown_handles(handles).await;
            write_collocated_marker(&ctl_path, false);
        }

        Commands::Daemon {
            vault,
            passphrase_file,
            passphrase_stdin,
            quorum_pairs,
            epoch_ms,
            domain_bits,
            smtp,
            imap,
            socks5,
            handle,
            http_bind,
            public_url,
            public_quorum_urls,
            persist_beacon,
            beacon_rotation_epochs,
            control_bind,
            control_file,
        } => {
            let clearnet = match (handle, http_bind) {
                (Some(h), Some(hb)) => Some(ClearnetConfig {
                    handle: h,
                    http_bind: hb,
                    public_url,
                    public_quorum_urls,
                    hosted_quorum: None,
                    epoch_override: None,
                    beacon_rotation_epochs,
                    persist_beacon,
                }),
                (Some(_), None) | (None, Some(_)) => {
                    bail!("--handle and --http-bind must both be specified to enable the clearnet gateway");
                }
                (None, None) => None,
            };

            let passphrase = resolve_single_passphrase(
                passphrase_file.as_deref(),
                passphrase_stdin,
                ENV_PASSPHRASE,
                "Vault passphrase: ",
            )?;
            let v = DeniableVault::open(&vault, &passphrase, KdfPreset::Production)
                .context("failed opening vault")?;
            drop(passphrase);

            let mut pairs = Vec::with_capacity(quorum_pairs.len());
            for spec in &quorum_pairs {
                pairs.push(parse_quorum_pair(spec)?);
            }
            let collocated = has_collocated_quorum(&pairs, false);
            if collocated {
                eprintln!("{COLLOCATED_QUORUM_WARNING}");
            }

            let ctl_path = resolve_control_file(control_file);

            let mut cfg = DaemonConfig::safe_defaults(pairs);
            cfg.epoch_ms = epoch_ms;
            cfg.domain_bits = domain_bits;
            cfg.socks5_proxy = socks5;
            cfg.smtp_bind = smtp;
            cfg.imap_bind = imap;
            cfg.control_bind = control_bind;
            cfg.control_file = Some(ctl_path.clone());
            cfg.clearnet = clearnet;

            let engine = DaemonEngine::new(v, cfg, None).await?;
            write_collocated_marker(&ctl_path, collocated);

            println!(
                "AnonMail daemon running (control file: {}).",
                ctl_path.display()
            );
            if let Some(url) = engine.clearnet_public_url() {
                println!("  Clearnet Email URL : {url}");
            }
            if let Some(s) = engine.smtp_local_addr() {
                println!(
                    "  SMTP Airlock       : {s} (auth required; run 'anonmail airlock-creds')"
                );
            }
            if let Some(i) = engine.imap_local_addr() {
                println!(
                    "  IMAP Airlock       : {i} (auth required; run 'anonmail airlock-creds')"
                );
            }
            let (shut_tx, shut_rx) = watch::channel(false);
            let run_shut = shut_rx.clone();
            let engine_handle = tokio::spawn(async move {
                let _ = engine.run(run_shut).await;
            });
            wait_for_ctrl_c(shut_tx).await;
            await_shutdown_handles(vec![engine_handle]).await;
            write_collocated_marker(&ctl_path, false);
        }

        Commands::RemoveContact {
            petname,
            control_file,
        } => {
            let ctl = resolve_control_file(control_file);
            match send_control_request(&ctl, ControlRequest::RemoveContact { petname })
                .await
                .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkContactRemoved { petname } => {
                    println!("Removed contact '{petname}' and its queued outbound work.")
                }
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::RenameContact {
            from,
            to,
            control_file,
        } => {
            let ctl = resolve_control_file(control_file);
            match send_control_request(&ctl, ControlRequest::RenameContact { from, to })
                .await
                .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkContactRenamed { from, to } => {
                    println!("Renamed contact '{from}' to '{to}'.")
                }
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::Invite {
            petname,
            authenticated: _,
            unauthenticated,
            expires_epochs,
            control_file,
        } => {
            let ctl = resolve_control_file(control_file);
            if unauthenticated {
                eprintln!(
                    "WARNING: Creating an unauthenticated invite (--unauthenticated). Anyone who obtains this URI can claim the contact slot."
                );
            }
            let req = ControlRequest::CreateInviteWithOptions {
                petname,
                authenticated: !unauthenticated,
                expires_epochs,
            };
            match send_control_request(&ctl, req)
                .await
                .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkInvite { uri } => println!("{uri}"),
                ControlResponse::OkAuthenticatedInvite {
                    uri,
                    auth_token_hex,
                } => {
                    println!("Invite URI : {uri}");
                    println!("Auth Token : {auth_token_hex}");
                }
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::Accept {
            petname,
            uri,
            uri_file,
            uri_stdin,
            auth_token,
            auth_token_file,
            auth_token_stdin,
            control_file,
        } => {
            let resolved_uri: Zeroizing<String> = if let Some(path) = uri_file {
                read_passphrase_file(&path)?
            } else if uri_stdin {
                let mut stdin = io::stdin().lock();
                read_passphrase_line(&mut stdin).context("failed reading invite URI from stdin")?
            } else if let Some(u) = uri {
                Zeroizing::new(u)
            } else {
                prompt_passphrase_tty("Invite URI or clearnet URL: ")?
            };

            let mut resolved_token: Option<Zeroizing<String>> = if let Some(path) = auth_token_file
            {
                Some(read_passphrase_file(&path)?)
            } else if auth_token_stdin {
                let mut stdin = io::stdin().lock();
                Some(
                    read_passphrase_line(&mut stdin)
                        .context("failed reading auth token from stdin")?,
                )
            } else if let Some(tok) = auth_token {
                Some(Zeroizing::new(tok))
            } else if let Ok(env_tok) = std::env::var(ENV_AUTH_TOKEN) {
                let mut z = Zeroizing::new(env_tok);
                trim_passphrase_in_place(&mut z);
                if z.is_empty() {
                    None
                } else {
                    Some(z)
                }
            } else {
                None
            };

            // If an authenticated nmep1 URI was supplied without a token and a TTY is attached,
            // prompt with echo disabled rather than requiring argv exposure.
            if resolved_token.is_none() {
                if let Ok(bundle) = PendingContactInvite::parse_invite_uri(resolved_uri.trim()) {
                    if bundle.requires_auth_token && io::stdin().is_terminal() {
                        resolved_token =
                            Some(prompt_passphrase_tty("Invite auth token (64-char hex): ")?);
                    }
                }
            }

            // Forward raw URI/URL untouched so DaemonEngine resolves clearnet beacons exclusively
            // over its configured --socks5 proxy and preserves sender_alias.
            let ctl = resolve_control_file(control_file);
            let req = build_accept_control_request(
                petname,
                resolved_uri.as_str().trim().to_string(),
                resolved_token.as_ref().map(|t| t.as_str().to_string()),
            );
            match send_control_request(&ctl, req)
                .await
                .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkUnit => println!("Accepted invite and queued intro PURB."),
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::Intros { control_file } => {
            let ctl = resolve_control_file(control_file);
            match send_control_request(&ctl, ControlRequest::ListQuarantinedIntros)
                .await
                .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkQuarantinedIntros { intros } => {
                    if intros.is_empty() {
                        println!("No quarantined clearnet introductions.");
                    } else {
                        for intro in intros {
                            println!(
                                "{} | alias={} | fp={} | epoch=#{}",
                                intro.intro_id_hex,
                                intro.sender_alias,
                                intro.fingerprint,
                                intro.received_epoch
                            );
                        }
                    }
                }
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::ApproveIntro {
            intro_id_hex,
            petname,
            control_file,
        } => {
            let ctl = resolve_control_file(control_file);
            match send_control_request(
                &ctl,
                ControlRequest::ApproveQuarantinedIntro {
                    intro_id_hex,
                    override_petname: petname,
                },
            )
            .await
            .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkApprovedContact {
                    petname,
                    fingerprint,
                } => {
                    println!("Approved contact '{petname}' (fingerprint: {fingerprint}).");
                }
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::RejectIntro {
            intro_id_hex,
            control_file,
        } => {
            let ctl = resolve_control_file(control_file);
            match send_control_request(
                &ctl,
                ControlRequest::RejectQuarantinedIntro { intro_id_hex },
            )
            .await
            .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkUnit => println!("Rejected and discarded quarantined intro."),
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::AirlockCreds { control_file } => {
            let ctl = resolve_control_file(control_file);
            match send_control_request(&ctl, ControlRequest::AirlockCredentials)
                .await
                .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkAirlockCredentials {
                    smtp_addr,
                    smtp_token,
                    imap_addr,
                    imap_token,
                } => {
                    if let (Some(addr), Some(tok)) = (smtp_addr, smtp_token) {
                        println!("SMTP Airlock : {addr}");
                        println!("SMTP Token   : {tok}");
                    } else {
                        println!("SMTP Airlock : disabled");
                    }
                    if let (Some(addr), Some(tok)) = (imap_addr, imap_token) {
                        println!("IMAP Airlock : {addr}");
                        println!("IMAP Token   : {tok}");
                    } else {
                        println!("IMAP Airlock : disabled");
                    }
                }
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::Send {
            to,
            subject,
            subject_stdin,
            body,
            body_file,
            body_stdin,
            attachments,
            burn_after_read,
            control_file,
        } => {
            let resolved_subject = if subject_stdin {
                let mut stdin = io::stdin().lock();
                read_passphrase_line(&mut stdin)
                    .context("failed reading subject line from stdin")?
                    .as_str()
                    .to_string()
            } else if let Some(s) = subject {
                s
            } else if io::stdin().is_terminal() {
                let mut stderr = io::stderr();
                write!(stderr, "Subject: ")?;
                stderr.flush()?;
                let mut stdin = io::stdin().lock();
                read_passphrase_line(&mut stdin)?.as_str().to_string()
            } else {
                bail!("missing message subject; provide --subject or --subject-stdin");
            };

            let resolved_body = if let Some(path) = body_file {
                read_bounded_utf8_file(&path, MAX_MIME_BYTES)?
                    .as_str()
                    .to_string()
            } else if body_stdin {
                read_bounded_stdin_utf8(MAX_MIME_BYTES)?
                    .as_str()
                    .to_string()
            } else if let Some(b) = body {
                b
            } else {
                bail!("missing message body; provide --body-file, --body-stdin, or --body");
            };

            let ctl = resolve_control_file(control_file);
            let mut att_dtos = Vec::with_capacity(attachments.len());
            for (idx, path) in attachments.iter().enumerate() {
                att_dtos.push(prepare_cli_attachment(path, idx + 1)?);
            }
            match send_control_request(
                &ctl,
                ControlRequest::SendMail {
                    to_petname: to,
                    subject: resolved_subject,
                    body: resolved_body,
                    attachments: att_dtos,
                    burn_after_read,
                },
            )
            .await
            .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkQueued { msg_id_hex, chunks } => {
                    println!(
                        "Queued {chunks} PURB chunk(s) [{msg_id_hex}] for constant-rate epoch transmission."
                    );
                }
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::Inbox { control_file } => {
            let ctl = resolve_control_file(control_file);
            match send_control_request(&ctl, ControlRequest::ListInbox)
                .await
                .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkInbox { messages } => {
                    if messages.is_empty() {
                        println!("Inbox empty.");
                    } else {
                        for m in messages {
                            println!(
                                "{} | {} | {} | {}{} | {}",
                                m.id_hex,
                                m.direction,
                                m.petname,
                                if m.subject.is_empty() && m.burn_after_read {
                                    "(burn-after-read)"
                                } else {
                                    m.subject.as_str()
                                },
                                if m.burn_after_read { " [BURN]" } else { "" },
                                if m.read { "READ" } else { "UNREAD" }
                            );
                        }
                    }
                }
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::Read {
            id_hex,
            no_burn,
            save_attachments,
            control_file,
        } => {
            let ctl = resolve_control_file(control_file);
            match send_control_request(
                &ctl,
                ControlRequest::ReadMessage {
                    id_hex,
                    trigger_burn: !no_burn,
                },
            )
            .await
            .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkRead { message } => {
                    println!("From    : {}", message.petname);
                    println!("Subject : {}", message.subject);
                    println!("Epoch   : #{}", message.epoch_utc);
                    if message.burned_now {
                        println!("Status  : SHREDDED ON READ");
                    }
                    println!("\n{}", message.body_text);
                    for att in &message.attachments {
                        println!(
                            "[Attachment: {} ({}, {} bytes)]",
                            att.filename,
                            att.content_type,
                            att.data.len()
                        );
                    }
                    if let Some(export_dir) = save_attachments {
                        if !message.attachments.is_empty() {
                            let saved = save_read_attachments(&export_dir, &message.attachments)?;
                            for p in saved {
                                println!("Saved attachment: {}", p.display());
                            }
                        }
                    }
                }
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::Burn {
            id_hex,
            control_file,
        } => {
            let ctl = resolve_control_file(control_file);
            match send_control_request(&ctl, ControlRequest::BurnMessage { id_hex })
                .await
                .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkUnit => {
                    println!("Message blocks overwritten with OS CSPRNG bytes and removed.");
                }
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::VerifyDeniability => {
            run_verify_deniability()?;
        }

        Commands::Status { control_file } => {
            let ctl = resolve_control_file(control_file);
            match send_control_request(&ctl, ControlRequest::Status)
                .await
                .map_err(anyhow::Error::msg)?
            {
                ControlResponse::OkStatus { status } => {
                    println!("Vault State     : {}", status.active_partition);
                    println!(
                        "Epoch Now       : #{} ({}ms)",
                        status.epoch_now, status.epoch_ms
                    );
                    println!("Last Sealed     : #{}", status.last_sealed_epoch);
                    println!(
                        "Constant Ticks  : {} real / {} chaff (queued: {})",
                        status.real_ticks, status.chaff_ticks, status.queued_outbound_chunks
                    );
                    println!(
                        "Quorum / Store  : {} pair(s), {} contact(s), {} inbox msg(s)",
                        status.quorum_pair_count, status.contact_count, status.inbox_count
                    );
                    if status.quarantined_intro_count > 0 {
                        println!(
                            "Quarantined     : {} pending clearnet intro(s) (run 'anonmail intros')",
                            status.quarantined_intro_count
                        );
                    }
                    if let Some(u) = status.clearnet_url {
                        println!("Clearnet URL    : {u}");
                    }
                    if let Some(s) = status.smtp_addr {
                        println!("SMTP Airlock    : {s}");
                    }
                    if let Some(i) = status.imap_addr {
                        println!("IMAP Airlock    : {i}");
                    }
                    if collocated_marker_path(&ctl).exists() {
                        eprintln!("{COLLOCATED_QUORUM_WARNING}");
                    }
                }
                ControlResponse::Err { message } => bail!("{message}"),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::Tui { control_file } => {
            let ctl = resolve_control_file(control_file);
            tui::run_tui(ctl)?;
        }
    }

    Ok(())
}

pub fn run_verify_deniability() -> anyhow::Result<()> {
    let (pending, uri, token) = PendingContactInvite::generate(vec!["127.0.0.1:7100".into()], 100)?;
    let accepted = BilateralRatchet::accept_invite_with_options(
        &uri,
        100,
        DEFAULT_NUM_SLOTS,
        "",
        Some(&*token),
    )?;
    let bob = accepted.ratchet;
    let mut alice =
        pending.complete_from_intro_purb(&accepted.intro_purb, 100, DEFAULT_NUM_SLOTS)?;

    let text = b"Message verified by designated symmetric MAC without non-repudiation";
    let (msg_id, merkle_root, slices) = plan_purb_chunks(text, 0)?;

    let send_mat = alice.derive_send_for_epoch(101, DEFAULT_NUM_SLOTS)?;
    let next_dh = alice.try_ensure_staged_dh_pub()?;
    let genuine_purb = seal_purb_chunk(
        &send_mat.purb_key,
        &send_mat.dv_mac_key,
        101,
        msg_id,
        0,
        1,
        0,
        next_dh,
        merkle_root,
        &slices[0],
    )?;

    let forged_text = b"Transcript constructed entirely by recipient using shared recv MAC key";
    let (f_id, f_root, f_slices) = plan_purb_chunks(forged_text, 0)?;
    let forged_purb = bob.forge_incoming_purb_as_recipient(
        101,
        DEFAULT_NUM_SLOTS,
        f_id,
        0,
        1,
        0,
        f_root,
        &f_slices[0],
        None,
        false,
    )?;

    let bob_recv = bob.peek_recv_for_epoch(101, 101, DEFAULT_NUM_SLOTS)?;
    let genuine_ok = bob_recv
        .iter()
        .any(|c| open_purb_chunk(&genuine_purb, &c.purb_key, &c.dv_mac_key, 101).is_ok());
    let forged_ok = bob_recv
        .iter()
        .any(|c| open_purb_chunk(&forged_purb, &c.purb_key, &c.dv_mac_key, 101).is_ok());

    assert!(genuine_ok && forged_ok);
    println!("NMEP/1 Designated-Verifier Deniability Check: PASS");
    println!("  Genuine sender PURB AEAD + dv_mac verified : {genuine_ok}");
    println!("  Recipient locally forged PURB verified     : {forged_ok}");
    println!(
        "  Canonical contact fingerprint              : {}",
        bob.contact_fingerprint()
    );
    println!("  Result: No third party can cryptographically prove sender authorship.");
    Ok(())
}
