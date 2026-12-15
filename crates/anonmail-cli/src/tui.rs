use crate::collocated_marker_path;
use anonmail_daemon::engine::{
    send_control_request, ContactSummary, ControlRequest, ControlResponse, DaemonStatus,
    InboxSummary, ReadMessageOutput,
};
use crossterm::{
    cursor::Show,
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap},
    Frame, Terminal,
};
use std::{io, path::PathBuf, sync::mpsc as std_mpsc, thread, time::Duration};
use zeroize::Zeroize;

const MIN_REALISTIC_UNIX_MS: u64 = 1_577_836_800_000; // 2020-01-01T00:00:00Z
const MAX_REALISTIC_UNIX_MS: u64 = 4_102_444_800_000; // 2100-01-01T00:00:00Z
const TUI_RPC_WAIT_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeMode {
    ObsidianSlate,
    ArchivalPaper,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThemePalette {
    pub name: &'static str,
    pub bg: Color,
    pub panel: Color,
    pub fg: Color,
    pub muted: Color,
    pub accent: Color,
    pub alert: Color,
}

impl ThemeMode {
    pub fn palette(self) -> ThemePalette {
        match self {
            Self::ObsidianSlate => ThemePalette {
                name: "Obsidian Slate",
                bg: Color::Rgb(0x0F, 0x12, 0x15),
                panel: Color::Rgb(0x17, 0x1C, 0x21),
                fg: Color::Rgb(0xEC, 0xEF, 0xF4),
                muted: Color::Rgb(0x9A, 0xA5, 0xB4),
                accent: Color::Rgb(0xD4, 0x9B, 0x35),
                alert: Color::Rgb(0xF0, 0x71, 0x67),
            },
            Self::ArchivalPaper => ThemePalette {
                name: "Archival Paper",
                bg: Color::Rgb(0xF7, 0xF5, 0xF0),
                panel: Color::Rgb(0xED, 0xE9, 0xE0),
                fg: Color::Rgb(0x18, 0x1A, 0x1D),
                muted: Color::Rgb(0x52, 0x58, 0x60),
                accent: Color::Rgb(0x8A, 0x56, 0x00),
                alert: Color::Rgb(0xB4, 0x23, 0x18),
            },
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            Self::ObsidianSlate => Self::ArchivalPaper,
            Self::ArchivalPaper => Self::ObsidianSlate,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusPane {
    Contacts,
    Inbox,
    Reader,
}

impl FocusPane {
    pub fn next(self) -> Self {
        match self {
            Self::Contacts => Self::Inbox,
            Self::Inbox => Self::Reader,
            Self::Reader => Self::Contacts,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Contacts => Self::Reader,
            Self::Inbox => Self::Contacts,
            Self::Reader => Self::Inbox,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActiveModal {
    None,
    Compose {
        field: usize,
        to: String,
        subject: String,
        burn: bool,
        body: String,
        error: Option<String>,
    },
    CreateInvite {
        petname: String,
        generated_uri: Option<String>,
        generated_auth_token: Option<String>,
        error: Option<String>,
    },
    AcceptInvite {
        field: usize,
        petname: String,
        uri: String,
        auth_token: String,
        error: Option<String>,
    },
    BurnReadConfirm {
        id_hex: String,
        petname: String,
        subject: String,
    },
    BurnConfirm {
        id_hex: String,
        subject: String,
    },
}

impl ActiveModal {
    fn zeroize_secrets(&mut self) {
        match self {
            Self::Compose { subject, body, .. } => {
                subject.zeroize();
                body.zeroize();
            }
            Self::CreateInvite {
                generated_uri,
                generated_auth_token,
                ..
            } => {
                if let Some(u) = generated_uri {
                    u.zeroize();
                }
                if let Some(t) = generated_auth_token {
                    t.zeroize();
                }
            }
            Self::AcceptInvite {
                uri, auth_token, ..
            } => {
                uri.zeroize();
                auth_token.zeroize();
            }
            Self::BurnReadConfirm { subject, .. } | Self::BurnConfirm { subject, .. } => {
                subject.zeroize();
            }
            Self::None => {}
        }
    }
}

/// Converts an epoch index and exact epoch_ms cadence into a coarse UTC timestamp string.
pub fn format_epoch_utc(epoch: u64, epoch_ms: u64) -> Option<String> {
    if epoch == 0 || epoch_ms == 0 {
        return None;
    }
    let unix_ms = epoch.checked_mul(epoch_ms)?;
    if !(MIN_REALISTIC_UNIX_MS..=MAX_REALISTIC_UNIX_MS).contains(&unix_ms) {
        return None;
    }
    let total_secs = unix_ms / 1000;
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let (year, month, day) = civil_from_days(days);
    Some(format!(
        "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02} UTC"
    ))
}

fn civil_from_days(days_since_unix_epoch: i64) -> (i64, u32, u32) {
    // Howard Hinnant civil-from-days algorithm for exact Gregorian calendar dates.
    let z = days_since_unix_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

/// RAII terminal restoration guard ensuring raw mode and alternate screen unwind on exit or panic.
pub struct TerminalGuard<F: FnOnce()> {
    cleanup: Option<F>,
}

impl<F: FnOnce()> TerminalGuard<F> {
    pub fn with_cleanup(cleanup: F) -> Self {
        Self {
            cleanup: Some(cleanup),
        }
    }
}

impl<F: FnOnce()> Drop for TerminalGuard<F> {
    fn drop(&mut self) {
        if let Some(cleanup) = self.cleanup.take() {
            cleanup();
        }
    }
}

struct RawTerminalSession {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
    _guard: TerminalGuard<fn()>,
}

fn enter_raw_terminal() -> anyhow::Result<RawTerminalSession> {
    fn restore_terminal() {
        let _ = disable_raw_mode();
        let mut out = io::stdout();
        let _ = execute!(out, LeaveAlternateScreen, Show);
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    if let Err(err) = execute!(stdout, EnterAlternateScreen) {
        let _ = disable_raw_mode();
        return Err(err.into());
    }
    let guard = TerminalGuard::with_cleanup(restore_terminal as fn());
    let term_backend = CrosstermBackend::new(stdout);
    let terminal = Terminal::new(term_backend)?;
    Ok(RawTerminalSession {
        terminal,
        _guard: guard,
    })
}

pub trait TuiBackend {
    fn request(&mut self, req: ControlRequest) -> ControlResponse;
}

pub struct DaemonRpcBackend {
    tx: Option<std_mpsc::Sender<(ControlRequest, std_mpsc::SyncSender<ControlResponse>)>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl DaemonRpcBackend {
    pub fn spawn(control_file: PathBuf) -> anyhow::Result<Self> {
        let (tx, rx) =
            std_mpsc::channel::<(ControlRequest, std_mpsc::SyncSender<ControlResponse>)>();
        let worker = thread::Builder::new()
            .name("anonmail-tui-rpc".into())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                while let Ok((req, reply_tx)) = rx.recv() {
                    let resp = match rt.block_on(send_control_request(&control_file, req)) {
                        Ok(r) => r,
                        Err(e) => ControlResponse::Err { message: e },
                    };
                    let _ = reply_tx.send(resp);
                }
            })?;
        Ok(Self {
            tx: Some(tx),
            worker: Some(worker),
        })
    }
}

impl Drop for DaemonRpcBackend {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

impl TuiBackend for DaemonRpcBackend {
    fn request(&mut self, req: ControlRequest) -> ControlResponse {
        let Some(ref tx) = self.tx else {
            return ControlResponse::Err {
                message: "TUI RPC worker shut down".into(),
            };
        };
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        if tx.send((req, reply_tx)).is_err() {
            return ControlResponse::Err {
                message: "TUI RPC worker disconnected".into(),
            };
        }
        match reply_rx.recv_timeout(TUI_RPC_WAIT_TIMEOUT) {
            Ok(resp) => resp,
            Err(_) => ControlResponse::Err {
                message: "daemon control request timed out".into(),
            },
        }
    }
}

pub struct TuiApp {
    pub theme: ThemeMode,
    pub focus: FocusPane,
    pub status: Option<DaemonStatus>,
    pub contacts: Vec<ContactSummary>,
    pub selected_contact: usize,
    pub inbox: Vec<InboxSummary>,
    pub selected_msg: usize,
    pub opened_msg: Option<ReadMessageOutput>,
    pub reader_scroll: u16,
    pub modal: ActiveModal,
    pub banner: Option<(bool, String)>,
    pub collocated_warning: Option<String>,
    pub should_quit: bool,
}

impl Drop for TuiApp {
    fn drop(&mut self) {
        self.modal.zeroize_secrets();
        self.opened_msg = None;
    }
}

impl Default for TuiApp {
    fn default() -> Self {
        Self::new()
    }
}

impl TuiApp {
    pub fn new() -> Self {
        Self {
            theme: ThemeMode::ObsidianSlate,
            focus: FocusPane::Inbox,
            status: None,
            contacts: Vec::new(),
            selected_contact: 0,
            inbox: Vec::new(),
            selected_msg: 0,
            opened_msg: None,
            reader_scroll: 0,
            modal: ActiveModal::None,
            banner: None,
            collocated_warning: None,
            should_quit: false,
        }
    }

    fn close_modal(&mut self) {
        self.modal.zeroize_secrets();
        self.modal = ActiveModal::None;
    }

    pub fn set_collocated_warning(&mut self, collocated: bool) {
        self.collocated_warning = if collocated {
            Some(
                "Quorum Peer 0+1 collocated on same host: single-host compromise defeats 2-server metadata privacy."
                    .to_string(),
            )
        } else {
            None
        };
    }

    pub fn refresh<B: TuiBackend>(&mut self, backend: &mut B) {
        match backend.request(ControlRequest::Status) {
            ControlResponse::OkStatus { status } => {
                if let Some(ref url) = status.clearnet_url {
                    let lower = url.to_ascii_lowercase();
                    if lower.contains("127.0.0.1")
                        || lower.contains("localhost")
                        || lower.contains("[::1]")
                    {
                        self.set_collocated_warning(true);
                    }
                }
                self.status = Some(status);
                if matches!(&self.banner, Some((true, msg)) if msg.contains("Daemon")) {
                    self.banner = None;
                }
            }
            ControlResponse::Err { message } => {
                self.status = None;
                self.banner = Some((
                    true,
                    format!(
                        "Daemon offline ({message}). Start with 'anonmail host' or 'anonmail daemon'."
                    ),
                ));
                return;
            }
            _ => {}
        }

        if let ControlResponse::OkContacts { contacts } =
            backend.request(ControlRequest::ListContacts)
        {
            self.contacts = contacts;
            if self.selected_contact >= self.contacts.len() && !self.contacts.is_empty() {
                self.selected_contact = self.contacts.len() - 1;
            }
        }
        if let ControlResponse::OkInbox { messages } = backend.request(ControlRequest::ListInbox) {
            self.inbox = messages;
            if self.selected_msg >= self.inbox.len() && !self.inbox.is_empty() {
                self.selected_msg = self.inbox.len() - 1;
            }
        }
    }

    pub fn handle_key<B: TuiBackend>(&mut self, key: KeyEvent, backend: &mut B) {
        // Ignore Release/Repeat events so Kitty/Windows keyboard protocols never fire double-Enter.
        if key.kind != KeyEventKind::Press {
            return;
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.close_modal();
            self.should_quit = true;
            return;
        }
        match &mut self.modal {
            ActiveModal::None => self.handle_main_key(key, backend),
            ActiveModal::Compose { .. } => self.handle_compose_key(key, backend),
            ActiveModal::CreateInvite { .. } => self.handle_create_invite_key(key, backend),
            ActiveModal::AcceptInvite { .. } => self.handle_accept_invite_key(key, backend),
            ActiveModal::BurnReadConfirm { .. } => self.handle_burn_read_confirm_key(key, backend),
            ActiveModal::BurnConfirm { .. } => self.handle_burn_confirm_key(key, backend),
        }
    }

    fn execute_read_message<B: TuiBackend>(
        &mut self,
        id_hex: String,
        trigger_burn: bool,
        backend: &mut B,
    ) {
        match backend.request(ControlRequest::ReadMessage {
            id_hex,
            trigger_burn,
        }) {
            ControlResponse::OkRead { message } => {
                let burned = message.burned_now;
                self.opened_msg = Some(message);
                self.reader_scroll = 0;
                self.focus = FocusPane::Reader;
                if burned {
                    self.banner = Some((
                        false,
                        "Burn-on-read message shredded on disk after opening.".into(),
                    ));
                }
                self.refresh(backend);
            }
            ControlResponse::Err { message } => {
                self.banner = Some((true, message));
            }
            _ => {}
        }
    }

    fn handle_main_key<B: TuiBackend>(&mut self, key: KeyEvent, backend: &mut B) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('q') if !ctrl => self.should_quit = true,
            KeyCode::Char('t') if !ctrl => self.theme = self.theme.toggle(),
            KeyCode::Char('r') if !ctrl => {
                self.refresh(backend);
                if self.status.is_some() {
                    self.banner = Some((false, "Synced with local daemon.".into()));
                }
            }
            KeyCode::Char('1') if !ctrl => self.focus = FocusPane::Contacts,
            KeyCode::Char('2') if !ctrl => self.focus = FocusPane::Inbox,
            KeyCode::Char('3') if !ctrl => self.focus = FocusPane::Reader,
            KeyCode::Esc => {
                // Only dismiss transient status notices; never dismiss collocated quorum warning.
                self.banner = None;
            }
            KeyCode::Tab => self.focus = self.focus.next(),
            KeyCode::BackTab => self.focus = self.focus.prev(),
            KeyCode::Char('j') if !ctrl => match self.focus {
                FocusPane::Contacts if !self.contacts.is_empty() => {
                    self.selected_contact =
                        (self.selected_contact + 1).min(self.contacts.len() - 1);
                }
                FocusPane::Inbox if !self.inbox.is_empty() => {
                    self.selected_msg = (self.selected_msg + 1).min(self.inbox.len() - 1);
                }
                FocusPane::Reader => {
                    self.reader_scroll = self.reader_scroll.saturating_add(1);
                }
                _ => {}
            },
            KeyCode::Down => match self.focus {
                FocusPane::Contacts if !self.contacts.is_empty() => {
                    self.selected_contact =
                        (self.selected_contact + 1).min(self.contacts.len() - 1);
                }
                FocusPane::Inbox if !self.inbox.is_empty() => {
                    self.selected_msg = (self.selected_msg + 1).min(self.inbox.len() - 1);
                }
                FocusPane::Reader => {
                    self.reader_scroll = self.reader_scroll.saturating_add(1);
                }
                _ => {}
            },
            KeyCode::Char('k') if !ctrl => match self.focus {
                FocusPane::Contacts => {
                    self.selected_contact = self.selected_contact.saturating_sub(1);
                }
                FocusPane::Inbox => {
                    self.selected_msg = self.selected_msg.saturating_sub(1);
                }
                FocusPane::Reader => {
                    self.reader_scroll = self.reader_scroll.saturating_sub(1);
                }
            },
            KeyCode::Up => match self.focus {
                FocusPane::Contacts => {
                    self.selected_contact = self.selected_contact.saturating_sub(1);
                }
                FocusPane::Inbox => {
                    self.selected_msg = self.selected_msg.saturating_sub(1);
                }
                FocusPane::Reader => {
                    self.reader_scroll = self.reader_scroll.saturating_sub(1);
                }
            },
            KeyCode::Enter => {
                if self.focus == FocusPane::Inbox {
                    if let Some(meta) = self.inbox.get(self.selected_msg).cloned() {
                        // ALWAYS require explicit confirmation for burn-after-read messages,
                        // regardless of whether `meta.read` was previously flipped.
                        if meta.burn_after_read {
                            self.modal = ActiveModal::BurnReadConfirm {
                                id_hex: meta.id_hex,
                                petname: meta.petname,
                                subject: meta.subject,
                            };
                        } else {
                            self.execute_read_message(meta.id_hex, false, backend);
                        }
                    }
                }
            }
            KeyCode::Char('c') if !ctrl => {
                let default_to = self
                    .contacts
                    .get(self.selected_contact)
                    .map(|c| c.petname.clone())
                    .unwrap_or_default();
                self.modal = ActiveModal::Compose {
                    field: 0,
                    to: default_to,
                    subject: String::new(),
                    burn: false,
                    body: String::new(),
                    error: None,
                };
            }
            KeyCode::Char('i') if !ctrl => {
                self.modal = ActiveModal::CreateInvite {
                    petname: String::new(),
                    generated_uri: None,
                    generated_auth_token: None,
                    error: None,
                };
            }
            KeyCode::Char('a') if !ctrl => {
                self.modal = ActiveModal::AcceptInvite {
                    field: 0,
                    petname: String::new(),
                    uri: String::new(),
                    auth_token: String::new(),
                    error: None,
                };
            }
            KeyCode::Char('b') if !ctrl => {
                if let Some(meta) = self.inbox.get(self.selected_msg) {
                    self.modal = ActiveModal::BurnConfirm {
                        id_hex: meta.id_hex.clone(),
                        subject: meta.subject.clone(),
                    };
                } else {
                    self.banner = Some((true, "No inbox message selected to burn.".into()));
                }
            }
            _ => {}
        }
    }

    fn handle_burn_read_confirm_key<B: TuiBackend>(&mut self, key: KeyEvent, backend: &mut B) {
        let ActiveModal::BurnReadConfirm { id_hex, .. } = &self.modal else {
            return;
        };
        match key.code {
            KeyCode::Esc => {
                self.close_modal();
            }
            KeyCode::Enter => {
                let id = id_hex.clone();
                self.close_modal();
                self.execute_read_message(id, true, backend);
            }
            _ => {}
        }
    }

    fn handle_compose_key<B: TuiBackend>(&mut self, key: KeyEvent, backend: &mut B) {
        let ActiveModal::Compose {
            field,
            to,
            subject,
            burn,
            body,
            error,
        } = &mut self.modal
        else {
            return;
        };

        if key.code == KeyCode::Esc {
            self.close_modal();
            return;
        }
        if key.code == KeyCode::Tab {
            *field = (*field + 1) % 5;
            return;
        }
        if key.code == KeyCode::BackTab {
            *field = if *field == 0 { 4 } else { *field - 1 };
            return;
        }

        let submit_requested = (*field == 4 && key.code == KeyCode::Enter)
            || (key.code == KeyCode::Char('s') && key.modifiers.contains(KeyModifiers::CONTROL))
            || (*field != 3 && key.code == KeyCode::Enter);

        if submit_requested {
            if to.trim().is_empty() || subject.trim().is_empty() || body.trim().is_empty() {
                *error = Some("Recipient, subject, and body are all required.".into());
                return;
            }
            let req = ControlRequest::SendMail {
                to_petname: to.trim().to_string(),
                subject: subject.trim().to_string(),
                body: body.clone(),
                attachments: vec![],
                burn_after_read: *burn,
            };
            match backend.request(req) {
                ControlResponse::OkQueued { msg_id_hex, chunks } => {
                    self.close_modal();
                    self.banner = Some((
                        false,
                        format!(
                            "Queued {chunks} PURB chunk(s) [{msg_id_hex}] for next epoch seal."
                        ),
                    ));
                    self.refresh(backend);
                }
                ControlResponse::Err { message } => {
                    *error = Some(message);
                }
                _ => {}
            }
            return;
        }

        match *field {
            0 => edit_text_input(to, key),
            1 => edit_text_input(subject, key),
            2 => {
                if key.code == KeyCode::Char(' ') {
                    *burn = !*burn;
                }
            }
            3 => {
                if key.code == KeyCode::Enter {
                    body.push('\n');
                } else {
                    edit_text_input(body, key);
                }
            }
            _ => {}
        }
    }

    fn handle_create_invite_key<B: TuiBackend>(&mut self, key: KeyEvent, backend: &mut B) {
        let ActiveModal::CreateInvite {
            petname,
            generated_uri,
            generated_auth_token,
            error,
        } = &mut self.modal
        else {
            return;
        };

        if key.code == KeyCode::Esc {
            self.close_modal();
            return;
        }
        if generated_uri.is_none() {
            if key.code == KeyCode::Enter {
                if petname.trim().is_empty() {
                    *error = Some("Enter a contact petname first.".into());
                    return;
                }
                match backend.request(ControlRequest::CreateInviteWithOptions {
                    petname: petname.trim().to_string(),
                    authenticated: true,
                    expires_epochs: None,
                }) {
                    ControlResponse::OkAuthenticatedInvite {
                        uri,
                        auth_token_hex,
                    } => {
                        *generated_uri = Some(uri);
                        *generated_auth_token = Some(auth_token_hex);
                        *error = None;
                        self.refresh(backend);
                    }
                    ControlResponse::OkInvite { uri } => {
                        *generated_uri = Some(uri);
                        *generated_auth_token = None;
                        *error = None;
                        self.refresh(backend);
                    }
                    ControlResponse::Err { message } => *error = Some(message),
                    _ => {}
                }
            } else {
                edit_text_input(petname, key);
            }
        }
    }

    fn handle_accept_invite_key<B: TuiBackend>(&mut self, key: KeyEvent, backend: &mut B) {
        let ActiveModal::AcceptInvite {
            field,
            petname,
            uri,
            auth_token,
            error,
        } = &mut self.modal
        else {
            return;
        };

        if key.code == KeyCode::Esc {
            self.close_modal();
            return;
        }
        if key.code == KeyCode::Tab {
            *field = (*field + 1) % 4;
            return;
        }
        if key.code == KeyCode::BackTab {
            *field = if *field == 0 { 3 } else { *field - 1 };
            return;
        }
        if key.code == KeyCode::Enter {
            if petname.trim().is_empty() || uri.trim().is_empty() {
                *error = Some("Petname and nmep1 URI (or clearnet URL) are required.".into());
                return;
            }
            let req = if auth_token.trim().is_empty() {
                ControlRequest::AcceptInvite {
                    petname: petname.trim().to_string(),
                    uri: uri.trim().to_string(),
                }
            } else {
                ControlRequest::AcceptInviteWithToken {
                    petname: petname.trim().to_string(),
                    uri: uri.trim().to_string(),
                    auth_token_hex: Some(auth_token.trim().to_string()),
                }
            };
            match backend.request(req) {
                ControlResponse::OkUnit => {
                    self.close_modal();
                    self.banner = Some((false, "Intro PURB queued for next epoch write.".into()));
                    self.refresh(backend);
                }
                ControlResponse::Err { message } => *error = Some(message),
                _ => {}
            }
            return;
        }
        match *field {
            0 => edit_text_input(petname, key),
            1 => edit_text_input(uri, key),
            2 => edit_text_input(auth_token, key),
            _ => {}
        }
    }

    fn handle_burn_confirm_key<B: TuiBackend>(&mut self, key: KeyEvent, backend: &mut B) {
        let ActiveModal::BurnConfirm { id_hex, .. } = &self.modal else {
            return;
        };
        match key.code {
            KeyCode::Esc => self.close_modal(),
            KeyCode::Enter => {
                let id = id_hex.clone();
                match backend.request(ControlRequest::BurnMessage { id_hex: id.clone() }) {
                    ControlResponse::OkUnit => {
                        if self.opened_msg.as_ref().map(|m| &m.id_hex) == Some(&id) {
                            self.opened_msg = None;
                        }
                        self.close_modal();
                        self.banner =
                            Some((false, "Message blocks shredded with CSPRNG noise.".into()));
                        self.refresh(backend);
                    }
                    ControlResponse::Err { message } => {
                        self.close_modal();
                        self.banner = Some((true, message));
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    pub fn draw(&self, f: &mut Frame) {
        let pal = self.theme.palette();
        let full = f.area();
        f.render_widget(Block::default().style(Style::default().bg(pal.bg)), full);

        let header_height = if self.collocated_warning.is_some() {
            3
        } else {
            2
        };

        let root_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(header_height),
                Constraint::Min(8),
                Constraint::Length(2),
            ])
            .split(full);

        self.draw_header(f, root_chunks[0], pal);

        if full.width >= 96 {
            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([
                    Constraint::Percentage(22),
                    Constraint::Percentage(33),
                    Constraint::Percentage(45),
                ])
                .split(root_chunks[1]);
            self.draw_contacts(f, cols[0], pal);
            self.draw_inbox(f, cols[1], pal);
            self.draw_reader(f, cols[2], pal);
        } else {
            let narrow_rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(2), Constraint::Min(6)])
                .split(root_chunks[1]);
            let tabs = Paragraph::new(Line::from(vec![
                Span::styled(
                    if self.focus == FocusPane::Contacts {
                        "[1:Contacts*]"
                    } else {
                        " 1:Contacts "
                    },
                    Style::default().fg(if self.focus == FocusPane::Contacts {
                        pal.accent
                    } else {
                        pal.muted
                    }),
                ),
                Span::raw("  "),
                Span::styled(
                    if self.focus == FocusPane::Inbox {
                        "[2:Inbox*]"
                    } else {
                        " 2:Inbox "
                    },
                    Style::default().fg(if self.focus == FocusPane::Inbox {
                        pal.accent
                    } else {
                        pal.muted
                    }),
                ),
                Span::raw("  "),
                Span::styled(
                    if self.focus == FocusPane::Reader {
                        "[3:Reader*]"
                    } else {
                        " 3:Reader "
                    },
                    Style::default().fg(if self.focus == FocusPane::Reader {
                        pal.accent
                    } else {
                        pal.muted
                    }),
                ),
            ]))
            .style(Style::default().bg(pal.bg));
            f.render_widget(tabs, narrow_rows[0]);

            match self.focus {
                FocusPane::Contacts => self.draw_contacts(f, narrow_rows[1], pal),
                FocusPane::Inbox => self.draw_inbox(f, narrow_rows[1], pal),
                FocusPane::Reader => self.draw_reader(f, narrow_rows[1], pal),
            }
        }

        self.draw_footer(f, root_chunks[2], pal);
        self.draw_modal(f, full, pal);
    }

    fn draw_header(&self, f: &mut Frame, area: Rect, pal: ThemePalette) {
        let line1 = if let Some(st) = &self.status {
            let clearnet = st
                .clearnet_url
                .as_deref()
                .unwrap_or("Local-only (no HTTP URL)");
            Line::from(vec![
                Span::styled(
                    "AnonMail NMEP/1 ",
                    Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
                ),
                Span::styled("[Unlocked Vault] ", Style::default().fg(pal.fg)),
                Span::styled(format!("URL: {clearnet} "), Style::default().fg(pal.muted)),
                Span::styled(
                    format!("| Theme: {}", pal.name),
                    Style::default().fg(pal.muted),
                ),
            ])
        } else {
            Line::from(vec![
                Span::styled(
                    "AnonMail NMEP/1 ",
                    Style::default().fg(pal.accent).add_modifier(Modifier::BOLD),
                ),
                Span::styled("[OFFLINE] ", Style::default().fg(pal.alert)),
                Span::styled(
                    format!("| Theme: {}", pal.name),
                    Style::default().fg(pal.muted),
                ),
            ])
        };

        let line2 = if let Some((is_err, msg)) = &self.banner {
            let tag = if *is_err { "[ERR] " } else { "[OK] " };
            let col = if *is_err { pal.alert } else { pal.accent };
            Line::from(vec![
                Span::styled(tag, Style::default().fg(col).add_modifier(Modifier::BOLD)),
                Span::styled(msg.clone(), Style::default().fg(pal.fg)),
            ])
        } else if let Some(st) = &self.status {
            if st.queued_outbound_chunks > 0 {
                Line::from(vec![Span::styled(
                    format!(
                        "[QUEUED FOR EPOCH SEAL] {} outbound chunk(s) awaiting Epoch #{} seal",
                        st.queued_outbound_chunks, st.epoch_now
                    ),
                    Style::default().fg(pal.accent),
                )])
            } else if st.quarantined_intro_count > 0 {
                Line::from(vec![Span::styled(
                    format!(
                        "[QUARANTINE] {} pending clearnet intro(s) awaiting review ('anonmail intros').",
                        st.quarantined_intro_count
                    ),
                    Style::default().fg(pal.accent),
                )])
            } else {
                Line::from(vec![Span::styled(
                    format!(
                        "Constant-rate chaff active across {} quorum pair(s). Press [c] to compose.",
                        st.quorum_pair_count
                    ),
                    Style::default().fg(pal.muted),
                )])
            }
        } else {
            Line::from(vec![Span::styled(
                "[ERR] Waiting for daemon control socket. Press [r] to retry.",
                Style::default().fg(pal.alert),
            )])
        };

        let mut lines = vec![line1, line2];
        if let Some(warn) = &self.collocated_warning {
            lines.push(Line::from(vec![
                Span::styled(
                    "[WARN] ",
                    Style::default().fg(pal.alert).add_modifier(Modifier::BOLD),
                ),
                Span::styled(warn.clone(), Style::default().fg(pal.alert)),
            ]));
        }

        let hdr = Paragraph::new(lines).style(Style::default().bg(pal.bg));
        f.render_widget(hdr, area);
    }

    fn pane_block<'a>(&self, title: &'a str, pane: FocusPane, pal: ThemePalette) -> Block<'a> {
        let focused = self.focus == pane;
        let full_title = if focused {
            format!(" {title} [FOCUS] ")
        } else {
            format!(" {title} ")
        };
        Block::default()
            .title(full_title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(if focused { pal.accent } else { pal.muted }))
            .style(Style::default().bg(pal.panel).fg(pal.fg))
    }

    fn draw_contacts(&self, f: &mut Frame, area: Rect, pal: ThemePalette) {
        let block = self.pane_block("Contacts", FocusPane::Contacts, pal);
        if self.contacts.is_empty() {
            let empty = Paragraph::new(
                "No contacts yet. Press [i] to generate an nmep1 invite or [a] to accept one.",
            )
            .block(block)
            .style(Style::default().fg(pal.muted).bg(pal.panel))
            .wrap(Wrap { trim: true });
            f.render_widget(empty, area);
            return;
        }
        let items: Vec<ListItem> = self
            .contacts
            .iter()
            .enumerate()
            .map(|(idx, c)| {
                let prefix = if idx == self.selected_contact {
                    "> "
                } else {
                    "  "
                };
                let style = if idx == self.selected_contact {
                    Style::default().fg(pal.accent).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(pal.fg)
                };
                let mut spans = vec![
                    Span::styled(format!("{prefix}{} ", c.petname), style),
                    Span::styled(format!("[{}]", c.status), Style::default().fg(pal.muted)),
                ];
                if let Some(fp) = &c.fingerprint {
                    spans.push(Span::styled(
                        format!(" {fp}"),
                        Style::default().fg(pal.muted),
                    ));
                }
                ListItem::new(Line::from(spans))
            })
            .collect();
        let mut state = ListState::default();
        state.select(Some(
            self.selected_contact
                .min(self.contacts.len().saturating_sub(1)),
        ));
        f.render_stateful_widget(List::new(items).block(block), area, &mut state);
    }

    fn draw_inbox(&self, f: &mut Frame, area: Rect, pal: ThemePalette) {
        let block = self.pane_block("Inbox", FocusPane::Inbox, pal);
        if self.inbox.is_empty() {
            let empty = Paragraph::new(
                "No messages in this vault. Press [c] to queue an email or wait for the next epoch seal.",
            )
            .block(block)
            .style(Style::default().fg(pal.muted).bg(pal.panel))
            .wrap(Wrap { trim: true });
            f.render_widget(empty, area);
            return;
        }
        let items: Vec<ListItem> = self
            .inbox
            .iter()
            .enumerate()
            .map(|(idx, m)| {
                let prefix = if idx == self.selected_msg { "> " } else { "  " };
                let burn_tag = if m.burn_after_read { " [BURN]" } else { "" };
                let read_tag = if m.read { "[READ]" } else { "[NEW]" };
                let subj_display = if m.subject.is_empty() && m.burn_after_read {
                    "(burn-after-read)"
                } else {
                    m.subject.as_str()
                };
                let subj_style = if idx == self.selected_msg {
                    Style::default().fg(pal.accent).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(pal.fg)
                };
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{prefix}{subj_display} "), subj_style),
                    Span::styled(
                        format!("{} {read_tag}", m.petname),
                        Style::default().fg(pal.muted),
                    ),
                    Span::styled(burn_tag, Style::default().fg(pal.alert)),
                ]))
            })
            .collect();
        let mut state = ListState::default();
        state.select(Some(
            self.selected_msg.min(self.inbox.len().saturating_sub(1)),
        ));
        f.render_stateful_widget(List::new(items).block(block), area, &mut state);
    }

    fn draw_reader(&self, f: &mut Frame, area: Rect, pal: ThemePalette) {
        let block = self.pane_block("Message Reader", FocusPane::Reader, pal);
        if let Some(msg) = &self.opened_msg {
            let epoch_ms = self.status.as_ref().map(|s| s.epoch_ms).unwrap_or(0);
            let epoch_label = match format_epoch_utc(msg.epoch_utc, epoch_ms) {
                Some(utc) => format!("#{} ({utc})", msg.epoch_utc),
                None => format!("#{}", msg.epoch_utc),
            };
            let mut lines = vec![
                Line::from(vec![
                    Span::styled("From: ", Style::default().fg(pal.muted)),
                    Span::styled(&msg.petname, Style::default().fg(pal.fg)),
                ]),
                Line::from(vec![
                    Span::styled("Subject: ", Style::default().fg(pal.muted)),
                    Span::styled(
                        &msg.subject,
                        Style::default().fg(pal.fg).add_modifier(Modifier::BOLD),
                    ),
                ]),
                Line::from(vec![
                    Span::styled("Epoch: ", Style::default().fg(pal.muted)),
                    Span::styled(epoch_label, Style::default().fg(pal.fg)),
                    Span::styled(
                        if msg.burned_now {
                            " [BURN-ON-READ SHREDDED]"
                        } else if msg.burn_after_read {
                            " [BURN]"
                        } else {
                            " [SEALED]"
                        },
                        Style::default().fg(if msg.burn_after_read {
                            pal.alert
                        } else {
                            pal.accent
                        }),
                    ),
                ]),
                Line::raw(""),
            ];
            for l in msg.body_text.lines() {
                lines.push(Line::styled(l, Style::default().fg(pal.fg)));
            }
            if !msg.attachments.is_empty() {
                lines.push(Line::raw(""));
                lines.push(Line::styled(
                    format!("Attachments ({}):", msg.attachments.len()),
                    Style::default().fg(pal.muted),
                ));
                for att in &msg.attachments {
                    lines.push(Line::styled(
                        format!(
                            "  {} ({}, {} bytes)",
                            att.filename,
                            att.content_type,
                            att.data.len()
                        ),
                        Style::default().fg(pal.fg),
                    ));
                }
            }
            let p = Paragraph::new(lines)
                .block(block)
                .scroll((self.reader_scroll, 0))
                .wrap(Wrap { trim: false });
            f.render_widget(p, area);
        } else {
            let p = Paragraph::new(
                "Select a message in Inbox and press [Enter] to decrypt and inspect it. Use [j/k] to scroll.",
            )
            .block(block)
            .style(Style::default().fg(pal.muted).bg(pal.panel))
            .wrap(Wrap { trim: true });
            f.render_widget(p, area);
        }
    }

    fn draw_footer(&self, f: &mut Frame, area: Rect, pal: ThemePalette) {
        let heartbeat = if let Some(st) = &self.status {
            format!(
                "Epoch #{} ({:.1}s) | Sealed #{} | Real {} / Chaff {} | Queued {}",
                st.epoch_now,
                (st.epoch_ms as f64) / 1000.0,
                st.last_sealed_epoch,
                st.real_ticks,
                st.chaff_ticks,
                st.queued_outbound_chunks
            )
        } else {
            "Epoch Heartbeat: Daemon disconnected".to_string()
        };
        let keys = "[Tab] Focus  [j/k] Move  [Enter] Read  [c] Compose  [i] Invite  [a] Accept  [b] Burn  [t] Theme  [q] Quit";
        let footer = Paragraph::new(vec![
            Line::styled(heartbeat, Style::default().fg(pal.accent)),
            Line::styled(keys, Style::default().fg(pal.muted)),
        ])
        .style(Style::default().bg(pal.bg));
        f.render_widget(footer, area);
    }

    fn draw_modal(&self, f: &mut Frame, full: Rect, pal: ThemePalette) {
        if matches!(self.modal, ActiveModal::None) {
            return;
        }
        let modal_w = full.width.saturating_sub(6).min(76);
        let modal_h = full.height.saturating_sub(4).min(18);
        let area = Rect {
            x: full.x + (full.width.saturating_sub(modal_w)) / 2,
            y: full.y + (full.height.saturating_sub(modal_h)) / 2,
            width: modal_w,
            height: modal_h,
        };
        f.render_widget(Clear, area);

        match &self.modal {
            ActiveModal::Compose {
                field,
                to,
                subject,
                burn,
                body,
                error,
            } => {
                let marker = |idx: usize| if *field == idx { "> " } else { "  " };
                let body_style = Style::default().fg(if *field == 3 { pal.accent } else { pal.fg });
                let mut lines = vec![
                    Line::styled(
                        format!("{}To (petname or clearnet URL): {to}", marker(0)),
                        Style::default().fg(if *field == 0 { pal.accent } else { pal.fg }),
                    ),
                    Line::styled(
                        format!("{}Subject: {subject}", marker(1)),
                        Style::default().fg(if *field == 1 { pal.accent } else { pal.fg }),
                    ),
                    Line::styled(
                        format!(
                            "{}Burn-on-read [Space]: [{}]",
                            marker(2),
                            if *burn { "x" } else { " " }
                        ),
                        Style::default().fg(if *field == 2 { pal.accent } else { pal.fg }),
                    ),
                ];
                let mut body_lines = body.split('\n');
                let first_body = body_lines.next().unwrap_or("");
                lines.push(Line::styled(
                    format!("{}Body: {first_body}", marker(3)),
                    body_style,
                ));
                for cont in body_lines {
                    lines.push(Line::styled(format!("        {cont}"), body_style));
                }
                lines.push(Line::styled(
                    format!("{}[Enter] Queue Encrypted Mail   [Esc] Cancel", marker(4)),
                    Style::default().fg(pal.muted),
                ));
                if let Some(e) = error {
                    lines.insert(
                        0,
                        Line::styled(format!("[ERR] {e}"), Style::default().fg(pal.alert)),
                    );
                }
                let p = Paragraph::new(lines)
                    .block(
                        Block::default()
                            .title(" Compose Mail [ESC to close] ")
                            .borders(Borders::ALL)
                            .border_style(Style::default().fg(pal.accent))
                            .style(Style::default().bg(pal.panel).fg(pal.fg)),
                    )
                    .wrap(Wrap { trim: false });
                f.render_widget(p, area);
            }
            ActiveModal::CreateInvite {
                petname,
                generated_uri,
                generated_auth_token,
                error,
            } => {
                let mut lines = vec![Line::styled(
                    format!("Contact Petname: {petname}"),
                    Style::default().fg(pal.fg),
                )];
                if let Some(uri) = generated_uri {
                    lines.push(Line::raw(""));
                    lines.push(Line::styled(
                        "Share this out-of-band invite URI:",
                        Style::default().fg(pal.accent),
                    ));
                    lines.push(Line::styled(uri.clone(), Style::default().fg(pal.fg)));
                    if let Some(tok) = generated_auth_token {
                        lines.push(Line::raw(""));
                        lines.push(Line::styled(
                            "Out-of-band Auth Token:",
                            Style::default().fg(pal.accent),
                        ));
                        lines.push(Line::styled(tok.clone(), Style::default().fg(pal.fg)));
                    }
                } else {
                    lines.push(Line::styled(
                        "[Enter] Generate Authenticated PQ Invite   [Esc] Cancel",
                        Style::default().fg(pal.muted),
                    ));
                }
                if let Some(e) = error {
                    lines.insert(
                        0,
                        Line::styled(format!("[ERR] {e}"), Style::default().fg(pal.alert)),
                    );
                }
                let p = Paragraph::new(lines)
                    .block(
                        Block::default()
                            .title(" Create PQ Invite [ESC to close] ")
                            .borders(Borders::ALL)
                            .border_style(Style::default().fg(pal.accent))
                            .style(Style::default().bg(pal.panel).fg(pal.fg)),
                    )
                    .wrap(Wrap { trim: false });
                f.render_widget(p, area);
            }
            ActiveModal::AcceptInvite {
                field,
                petname,
                uri,
                auth_token,
                error,
            } => {
                let marker = |idx: usize| if *field == idx { "> " } else { "  " };
                let mut lines = vec![
                    Line::styled(
                        format!("{}Petname: {petname}", marker(0)),
                        Style::default().fg(if *field == 0 { pal.accent } else { pal.fg }),
                    ),
                    Line::styled(
                        format!("{}nmep1 URI or Clearnet URL: {uri}", marker(1)),
                        Style::default().fg(if *field == 1 { pal.accent } else { pal.fg }),
                    ),
                    Line::styled(
                        format!(
                            "{}Auth Token (optional for beacons): {auth_token}",
                            marker(2)
                        ),
                        Style::default().fg(if *field == 2 { pal.accent } else { pal.fg }),
                    ),
                    Line::styled(
                        format!("{}[Enter] Accept and Queue Intro   [Esc] Cancel", marker(3)),
                        Style::default().fg(pal.muted),
                    ),
                ];
                if let Some(e) = error {
                    lines.insert(
                        0,
                        Line::styled(format!("[ERR] {e}"), Style::default().fg(pal.alert)),
                    );
                }
                let p = Paragraph::new(lines)
                    .block(
                        Block::default()
                            .title(" Accept Invite [ESC to close] ")
                            .borders(Borders::ALL)
                            .border_style(Style::default().fg(pal.accent))
                            .style(Style::default().bg(pal.panel).fg(pal.fg)),
                    )
                    .wrap(Wrap { trim: false });
                f.render_widget(p, area);
            }
            ActiveModal::BurnReadConfirm {
                petname, subject, ..
            } => {
                let display_subj = if subject.is_empty() {
                    "(burn-after-read)"
                } else {
                    subject.as_str()
                };
                let lines = vec![
                    Line::styled(
                        format!("Burn-on-read message from {petname}: \"{display_subj}\""),
                        Style::default().fg(pal.alert).add_modifier(Modifier::BOLD),
                    ),
                    Line::raw(""),
                    Line::styled(
                        "Decrypting this message immediately overwrites its 4096-byte vault blocks on disk with CSPRNG bytes.",
                        Style::default().fg(pal.fg),
                    ),
                    Line::raw(""),
                    Line::styled(
                        "[Enter] Decrypt and Shred   [Esc] Keep Sealed",
                        Style::default().fg(pal.accent),
                    ),
                ];
                let p = Paragraph::new(lines)
                    .block(
                        Block::default()
                            .title(" Confirm Burn-on-Read [ESC to keep sealed] ")
                            .borders(Borders::ALL)
                            .border_style(Style::default().fg(pal.alert))
                            .style(Style::default().bg(pal.panel).fg(pal.fg)),
                    )
                    .wrap(Wrap { trim: true });
                f.render_widget(p, area);
            }
            ActiveModal::BurnConfirm { subject, .. } => {
                let display_subj = if subject.is_empty() {
                    "(burn-after-read)"
                } else {
                    subject.as_str()
                };
                let lines = vec![
                    Line::styled(
                        format!("Shred all 4096-byte vault blocks for \"{display_subj}\"?"),
                        Style::default().fg(pal.alert).add_modifier(Modifier::BOLD),
                    ),
                    Line::raw(""),
                    Line::styled(
                        "[Enter] Shred Permanently   [Esc] Cancel",
                        Style::default().fg(pal.fg),
                    ),
                ];
                let p = Paragraph::new(lines)
                    .block(
                        Block::default()
                            .title(" Confirm Burn [ESC to close] ")
                            .borders(Borders::ALL)
                            .border_style(Style::default().fg(pal.alert))
                            .style(Style::default().bg(pal.panel).fg(pal.fg)),
                    )
                    .wrap(Wrap { trim: true });
                f.render_widget(p, area);
            }
            ActiveModal::None => {}
        }
    }
}

fn edit_text_input(dst: &mut String, key: KeyEvent) {
    match key.code {
        KeyCode::Backspace => {
            dst.pop();
        }
        KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
            dst.push(c);
        }
        _ => {}
    }
}

pub fn run_tui(control_file: PathBuf) -> anyhow::Result<()> {
    let collocated = collocated_marker_path(&control_file).exists();
    let mut backend = DaemonRpcBackend::spawn(control_file)?;
    let mut app = TuiApp::new();
    app.set_collocated_warning(collocated);
    app.refresh(&mut backend);

    let mut session = enter_raw_terminal()?;
    run_tui_loop(&mut session.terminal, &mut app, &mut backend)
}

fn run_tui_loop<B: ratatui::backend::Backend, D: TuiBackend>(
    terminal: &mut Terminal<B>,
    app: &mut TuiApp,
    backend: &mut D,
) -> anyhow::Result<()>
where
    B::Error: Send + Sync + 'static,
{
    let mut tick_counter = 0u32;
    loop {
        terminal.draw(|f| app.draw(f))?;
        if app.should_quit {
            break;
        }
        if event::poll(Duration::from_millis(250))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    app.handle_key(key, backend);
                }
            }
        } else {
            tick_counter += 1;
            if tick_counter.is_multiple_of(8) && matches!(app.modal, ActiveModal::None) {
                app.refresh(backend);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    struct MockBackend {
        online: bool,
        contacts: Vec<ContactSummary>,
        inbox: Vec<InboxSummary>,
        queued: usize,
    }

    impl TuiBackend for MockBackend {
        fn request(&mut self, req: ControlRequest) -> ControlResponse {
            if !self.online {
                return ControlResponse::Err {
                    message: "connection refused".into(),
                };
            }
            match req {
                ControlRequest::Status => ControlResponse::OkStatus {
                    status: DaemonStatus {
                        epoch_now: 59_000_000,
                        epoch_ms: 30_000,
                        last_sealed_epoch: 58_999_999,
                        active_partition: "Unlocked Vault".into(),
                        real_ticks: 3,
                        chaff_ticks: 12,
                        queued_outbound_chunks: self.queued,
                        quorum_pair_count: 2,
                        contact_count: self.contacts.len(),
                        quarantined_intro_count: 0,
                        inbox_count: self.inbox.len(),
                        smtp_addr: None,
                        imap_addr: None,
                        clearnet_url: Some("https://mail.example.org/u/alice".into()),
                        pending_vault_stores: 0,
                    },
                },
                ControlRequest::ListContacts => ControlResponse::OkContacts {
                    contacts: self.contacts.clone(),
                },
                ControlRequest::ListInbox => ControlResponse::OkInbox {
                    messages: self.inbox.clone(),
                },
                ControlRequest::CreateInvite { petname } => ControlResponse::OkInvite {
                    uri: format!("nmep1:mock-invite-for-{petname}"),
                },
                ControlRequest::CreateInviteWithOptions {
                    petname,
                    authenticated,
                    ..
                } => {
                    if authenticated {
                        ControlResponse::OkAuthenticatedInvite {
                            uri: format!("nmep1:mock-invite-for-{petname}"),
                            auth_token_hex: "aa".repeat(32),
                        }
                    } else {
                        ControlResponse::OkInvite {
                            uri: format!("nmep1:mock-invite-for-{petname}"),
                        }
                    }
                }
                ControlRequest::AcceptInvite { petname, .. }
                | ControlRequest::AcceptInviteWithToken { petname, .. } => {
                    self.contacts.push(ContactSummary {
                        petname,
                        status: "PENDING-INTRO".into(),
                        fingerprint: Some("a1b2-c3d4-e5f6-0718".into()),
                        created_epoch: 59_000_000,
                        last_sync_epoch: 59_000_000,
                    });
                    ControlResponse::OkUnit
                }
                ControlRequest::SendMail { .. } => {
                    self.queued += 1;
                    ControlResponse::OkQueued {
                        msg_id_hex: "01020304".into(),
                        chunks: 1,
                    }
                }
                ControlRequest::ReadMessage { id_hex, .. } => {
                    let item = self.inbox.iter().find(|m| m.id_hex == id_hex).cloned();
                    match item {
                        Some(m) => {
                            if m.burn_after_read {
                                self.inbox.retain(|x| x.id_hex != id_hex);
                            }
                            ControlResponse::OkRead {
                                message: ReadMessageOutput {
                                    id_hex,
                                    petname: m.petname,
                                    subject: if m.subject.is_empty() {
                                        "Decrypted Burn Subject".into()
                                    } else {
                                        m.subject
                                    },
                                    body_text: "Decrypted body text".into(),
                                    attachments: vec![],
                                    epoch_utc: m.epoch_utc,
                                    burn_after_read: m.burn_after_read,
                                    burned_now: m.burn_after_read,
                                },
                            }
                        }
                        None => ControlResponse::Err {
                            message: "not found".into(),
                        },
                    }
                }
                ControlRequest::BurnMessage { id_hex } => {
                    self.inbox.retain(|m| m.id_hex != id_hex);
                    ControlResponse::OkUnit
                }
                _ => ControlResponse::OkUnit,
            }
        }
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn buffer_text(term: &Terminal<TestBackend>) -> String {
        let buf = term.backend().buffer();
        let mut s = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                s.push_str(buf[(x, y)].symbol());
            }
            s.push('\n');
        }
        s
    }

    #[test]
    fn tui_covers_states_themes_responsive_breakpoints_and_keyboard_flows() {
        let mut backend = MockBackend {
            online: false,
            contacts: vec![],
            inbox: vec![],
            queued: 0,
        };
        let mut app = TuiApp::new();
        let mut term = Terminal::new(TestBackend::new(120, 36)).unwrap();

        app.refresh(&mut backend);
        term.draw(|f| app.draw(f)).unwrap();
        let offline_screen = buffer_text(&term);
        assert!(offline_screen.contains("[OFFLINE]"));
        assert!(offline_screen.contains("[ERR]"));

        backend.online = true;
        app.refresh(&mut backend);
        term.draw(|f| app.draw(f)).unwrap();
        let empty_screen = buffer_text(&term);
        assert!(empty_screen.contains("[Unlocked Vault]"));
        assert!(!empty_screen.contains("Decoy"));
        assert!(!empty_screen.contains("Inner (Real)"));
        assert!(empty_screen.contains("No contacts yet."));
        assert!(empty_screen.contains("No messages in this vault."));
        assert!(empty_screen.contains("https://mail.example.org/u/alice"));

        // Number keys 1/2/3 switch focus panes directly.
        app.handle_key(key(KeyCode::Char('1')), &mut backend);
        assert_eq!(app.focus, FocusPane::Contacts);
        app.handle_key(key(KeyCode::Char('3')), &mut backend);
        assert_eq!(app.focus, FocusPane::Reader);
        app.handle_key(key(KeyCode::Char('2')), &mut backend);
        assert_eq!(app.focus, FocusPane::Inbox);

        app.handle_key(key(KeyCode::Char('i')), &mut backend);
        for ch in "bob".chars() {
            app.handle_key(key(KeyCode::Char(ch)), &mut backend);
        }
        app.handle_key(key(KeyCode::Enter), &mut backend);
        term.draw(|f| app.draw(f)).unwrap();
        let invite_screen = buffer_text(&term);
        assert!(invite_screen.contains("nmep1:mock-invite-for-bob"));
        assert!(invite_screen.contains("Out-of-band Auth Token:"));
        app.handle_key(key(KeyCode::Esc), &mut backend);
        assert!(matches!(app.modal, ActiveModal::None));

        // Accept invite tests Tab and BackTab backward navigation cleanly.
        app.handle_key(key(KeyCode::Char('a')), &mut backend);
        for ch in "alice".chars() {
            app.handle_key(key(KeyCode::Char(ch)), &mut backend);
        }
        app.handle_key(key(KeyCode::Tab), &mut backend);
        app.handle_key(key(KeyCode::Tab), &mut backend);
        app.handle_key(key(KeyCode::BackTab), &mut backend);
        if let ActiveModal::AcceptInvite { field, .. } = app.modal {
            assert_eq!(field, 1, "BackTab must move backward to field 1");
        } else {
            panic!("expected AcceptInvite modal");
        }
        for ch in "https://mail.example.org/u/alice".chars() {
            app.handle_key(key(KeyCode::Char(ch)), &mut backend);
        }
        app.handle_key(key(KeyCode::Enter), &mut backend);
        assert_eq!(backend.contacts.len(), 1);

        app.handle_key(key(KeyCode::Char('c')), &mut backend);
        app.handle_key(key(KeyCode::Enter), &mut backend);
        term.draw(|f| app.draw(f)).unwrap();
        assert!(buffer_text(&term).contains("[ERR]"));
        app.handle_key(key(KeyCode::Esc), &mut backend);

        // Multiline compose renders separate lines properly.
        app.handle_key(key(KeyCode::Char('c')), &mut backend);
        app.handle_key(key(KeyCode::Tab), &mut backend);
        for ch in "Briefing".chars() {
            app.handle_key(key(KeyCode::Char(ch)), &mut backend);
        }
        app.handle_key(key(KeyCode::Tab), &mut backend);
        app.handle_key(key(KeyCode::Char(' ')), &mut backend);
        app.handle_key(key(KeyCode::Tab), &mut backend);
        for ch in "Line1".chars() {
            app.handle_key(key(KeyCode::Char(ch)), &mut backend);
        }
        app.handle_key(key(KeyCode::Enter), &mut backend);
        for ch in "Line2".chars() {
            app.handle_key(key(KeyCode::Char(ch)), &mut backend);
        }
        term.draw(|f| app.draw(f)).unwrap();
        let compose_txt = buffer_text(&term);
        assert!(compose_txt.contains("Line1") && compose_txt.contains("Line2"));
        app.handle_key(key(KeyCode::Tab), &mut backend);
        app.handle_key(key(KeyCode::Enter), &mut backend);
        assert_eq!(backend.queued, 1);
        app.handle_key(key(KeyCode::Esc), &mut backend);
        term.draw(|f| app.draw(f)).unwrap();
        assert!(buffer_text(&term).contains("[QUEUED FOR EPOCH SEAL]"));

        backend.inbox.push(InboxSummary {
            id_hex: "bb22".into(),
            petname: "alice".into(),
            direction: "IN".into(),
            subject: "Manual Burn Target".into(),
            epoch_utc: 58_999_990,
            burn_after_read: false,
            read: true,
        });
        app.refresh(&mut backend);
        app.focus = FocusPane::Inbox;
        app.handle_key(key(KeyCode::Char('b')), &mut backend);
        term.draw(|f| app.draw(f)).unwrap();
        assert!(buffer_text(&term).contains("Confirm Burn"));
        app.handle_key(key(KeyCode::Enter), &mut backend);
        assert!(backend.inbox.is_empty());

        // Burn-after-read message marked `read: true` (e.g., via --no-burn) MUST still require
        // BurnReadConfirm AND ignore KeyEventKind::Release events!
        backend.inbox.push(InboxSummary {
            id_hex: "aa11".into(),
            petname: "alice".into(),
            direction: "IN".into(),
            subject: String::new(),
            epoch_utc: 58_999_995,
            burn_after_read: true,
            read: true,
        });
        app.refresh(&mut backend);
        app.focus = FocusPane::Inbox;
        // First Enter Press opens BurnReadConfirm modal without shredding.
        app.handle_key(key(KeyCode::Enter), &mut backend);
        assert!(matches!(app.modal, ActiveModal::BurnReadConfirm { .. }));
        assert_eq!(backend.inbox.len(), 1);
        // Immediate Enter Release (Kitty/Windows) must be ignored and NOT confirm burn!
        let mut release_enter = key(KeyCode::Enter);
        release_enter.kind = KeyEventKind::Release;
        app.handle_key(release_enter, &mut backend);
        assert!(matches!(app.modal, ActiveModal::BurnReadConfirm { .. }));
        assert_eq!(backend.inbox.len(), 1);
        term.draw(|f| app.draw(f)).unwrap();
        assert!(buffer_text(&term).contains("Confirm Burn-on-Read"));

        // Esc keeps message sealed.
        app.handle_key(key(KeyCode::Esc), &mut backend);
        assert!(matches!(app.modal, ActiveModal::None));
        assert_eq!(backend.inbox.len(), 1);

        // Confirming with two Press Enters reads and shreds.
        app.handle_key(key(KeyCode::Enter), &mut backend);
        app.handle_key(key(KeyCode::Enter), &mut backend);
        assert!(backend.inbox.is_empty());

        let mut narrow_term = Terminal::new(TestBackend::new(80, 24)).unwrap();
        narrow_term.draw(|f| app.draw(f)).unwrap();
        let narrow_txt = buffer_text(&narrow_term);
        assert!(narrow_txt.contains("[3:Reader*]"));
        assert!(narrow_txt.contains("Decrypted body text"));
        assert!(narrow_txt.contains("UTC"));
        assert_eq!(
            narrow_term.backend().buffer()[(0, 0)].bg,
            Color::Rgb(0x0F, 0x12, 0x15)
        );

        app.handle_key(key(KeyCode::Char('t')), &mut backend);
        assert_eq!(app.theme, ThemeMode::ArchivalPaper);
        narrow_term.draw(|f| app.draw(f)).unwrap();
        assert_eq!(
            narrow_term.backend().buffer()[(0, 0)].bg,
            Color::Rgb(0xF7, 0xF5, 0xF0)
        );

        // Ctrl+C quits cleanly even from inside an active modal.
        app.handle_key(key(KeyCode::Char('c')), &mut backend);
        assert!(matches!(app.modal, ActiveModal::Compose { .. }));
        app.handle_key(
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
            &mut backend,
        );
        assert!(app.should_quit);
    }
}
