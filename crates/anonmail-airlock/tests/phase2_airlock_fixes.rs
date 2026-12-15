use anonmail_airlock::{
    imap_local::{
        ImapAirlockConfig, ImapAirlockServer, ImapMailboxBackend, ImapMessageSummary,
        ImapStoredMessage,
    },
    sanitizer::{
        is_active_attachment, render_local_rfc5322, sanitize_alias, sanitize_filename,
        sanitize_header_value, sanitize_petname, sanitize_recipient_target, sanitize_rfc5322,
        scrub_jpeg_metadata, scrub_png_metadata, strip_html_to_text, SanitizedAttachment,
        SanitizedEnvelope,
    },
    smtp_local::{SmtpAirlockConfig, SmtpAirlockServer},
    AirlockError, MIN_AUTH_TOKEN_LEN,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, watch},
};

const TEST_TOK: &str = "phase2-airlock-secret-token-0123456789";

fn crc32_ieee(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in chunk_type.iter().chain(data.iter()) {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn push_png_chunk(dst: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    dst.extend_from_slice(&(data.len() as u32).to_be_bytes());
    dst.extend_from_slice(tag);
    dst.extend_from_slice(data);
    dst.extend_from_slice(&crc32_ieee(tag, data).to_be_bytes());
}

fn valid_1x1_png() -> Vec<u8> {
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    let ihdr = [0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0];
    push_png_chunk(&mut png, b"IHDR", &ihdr);
    push_png_chunk(&mut png, b"IDAT", b"PIXELS");
    push_png_chunk(&mut png, b"IEND", &[]);
    png
}

fn valid_minimal_jpeg() -> Vec<u8> {
    vec![
        0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x04, 0x01, 0x02, 0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0xAA,
        0xFF, 0xD9,
    ]
}

struct MockImapBackend {
    msgs: Mutex<Vec<ImapStoredMessage>>,
    fail_list: AtomicBool,
    fail_burn: AtomicBool,
    fail_mark_seen: AtomicBool,
}

impl MockImapBackend {
    fn new(msgs: Vec<ImapStoredMessage>) -> Arc<Self> {
        Arc::new(Self {
            msgs: Mutex::new(msgs),
            fail_list: AtomicBool::new(false),
            fail_burn: AtomicBool::new(false),
            fail_mark_seen: AtomicBool::new(false),
        })
    }
}

impl ImapMailboxBackend for MockImapBackend {
    fn epoch_duration_ms(&self) -> u64 {
        30_000
    }

    fn list_messages(&self) -> Result<Vec<ImapStoredMessage>, String> {
        if self.fail_list.load(Ordering::Relaxed) {
            return Err("simulated vault read error".to_string());
        }
        Ok(self.msgs.lock().unwrap().clone())
    }

    fn list_summaries(&self) -> Result<Vec<ImapMessageSummary>, String> {
        if self.fail_list.load(Ordering::Relaxed) {
            return Err("simulated vault summary error".to_string());
        }
        Ok(self
            .msgs
            .lock()
            .unwrap()
            .iter()
            .map(|m| ImapMessageSummary {
                uid: m.uid,
                petname: m.petname.clone(),
                subject: m.envelope.subject.clone(),
                coarse_epoch_utc: m.envelope.coarse_epoch_utc,
                burn_after_read: m.envelope.burn_after_read,
                seen: m.seen,
            })
            .collect())
    }

    fn mark_seen(&self, uids: &[u32]) -> Result<(), String> {
        if self.fail_mark_seen.load(Ordering::Relaxed) {
            return Err("simulated mark_seen error".to_string());
        }
        let mut g = self.msgs.lock().unwrap();
        for m in g.iter_mut() {
            if uids.contains(&m.uid) {
                m.seen = true;
            }
        }
        Ok(())
    }

    fn mark_unseen(&self, uids: &[u32]) -> Result<(), String> {
        if self.fail_mark_seen.load(Ordering::Relaxed) {
            return Err("simulated mark_unseen error".to_string());
        }
        let mut g = self.msgs.lock().unwrap();
        for m in g.iter_mut() {
            if uids.contains(&m.uid) {
                m.seen = false;
            }
        }
        Ok(())
    }

    fn burn_uids(&self, uids: &[u32]) -> Result<usize, String> {
        if self.fail_burn.load(Ordering::Relaxed) {
            return Err("simulated vault burn failure".to_string());
        }
        let mut g = self.msgs.lock().unwrap();
        let before = g.len();
        g.retain(|m| !uids.contains(&m.uid));
        Ok(before - g.len())
    }
}

fn make_msg(uid: u32, petname: &str, subject: &str, body: &str, burn: bool) -> ImapStoredMessage {
    ImapStoredMessage {
        uid,
        petname: petname.to_string(),
        envelope: SanitizedEnvelope {
            subject: subject.to_string(),
            body_text: body.to_string(),
            attachments: vec![],
            coarse_epoch_utc: 1000,
            burn_after_read: burn,
        },
        seen: false,
    }
}

async fn read_available(stream: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_millis(80), stream.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => out.extend_from_slice(&tmp[..n]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn air_01_html_entity_quadratic_dos_and_header_count_eliminated() {
    let amp_bomb = "&".repeat(400_000);
    let t0 = Instant::now();
    let res = strip_html_to_text(&amp_bomb);
    let elapsed = t0.elapsed();
    assert_eq!(res.len(), 400_000);
    assert!(
        elapsed < Duration::from_millis(500),
        "decode_html_entities must be O(N), took {elapsed:?}"
    );

    let big_script = format!("<script>{}</script><p>ok</p>", "x".repeat(200_000));
    let t1 = Instant::now();
    let cleaned = strip_html_to_text(&big_script);
    assert_eq!(cleaned, "ok");
    assert!(t1.elapsed() < Duration::from_millis(500));

    let cr_bomb = format!("{}{}", "A".repeat(256), "\r".repeat(200_000));
    let t2 = Instant::now();
    let hdr = sanitize_header_value(&cr_bomb, 256);
    assert_eq!(hdr.len(), 256);
    assert!(t2.elapsed() < Duration::from_millis(200));
}

#[tokio::test]
async fn air_02_and_air_03_imap_fetch_item_cap_and_search_limits() {
    let msgs: Vec<ImapStoredMessage> = (1..=20)
        .map(|i| make_msg(i, "alice", &format!("Subj {i}"), "body text", false))
        .collect();
    let backend = MockImapBackend::new(msgs);
    let srv = ImapAirlockServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        ImapAirlockConfig::new(TEST_TOK).unwrap(),
        backend,
    )
    .await
    .unwrap();
    let addr = srv.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = srv.run(shut_rx).await;
    });

    let mut c = TcpStream::connect(addr).await.unwrap();
    let _ = read_available(&mut c).await;
    c.write_all(format!("A1 LOGIN op {TEST_TOK}\r\nA2 SELECT INBOX\r\n").as_bytes())
        .await
        .unwrap();
    let _ = read_available(&mut c).await;

    // AIR-02: 500 repeated BODY[] items rejected with BAD (no OOM amplification).
    let repeated_items = vec!["BODY[]"; 500].join(" ");
    c.write_all(format!("A3 FETCH 1 ({repeated_items})\r\n").as_bytes())
        .await
        .unwrap();
    let resp = read_available(&mut c).await;
    assert!(resp.contains("A3 BAD"), "expected BAD, got: {resp}");

    // AIR-02: deduplicating duplicate items within limit returns single UID & FLAGS.
    c.write_all(b"A4 FETCH 1 (UID UID FLAGS FLAGS)\r\n")
        .await
        .unwrap();
    let resp = read_available(&mut c).await;
    assert_eq!(resp.matches("UID 1").count(), 1, "got: {resp}");
    assert!(resp.contains("A4 OK FETCH"));

    // AIR-03: 200 repeated `1:*` predicates rejected fast with BAD.
    let repeated_search = vec!["1:*"; 200].join(" ");
    let t0 = Instant::now();
    c.write_all(format!("A5 SEARCH {repeated_search}\r\n").as_bytes())
        .await
        .unwrap();
    let resp = read_available(&mut c).await;
    assert!(resp.contains("A5 BAD"), "expected BAD, got: {resp}");
    assert!(t0.elapsed() < Duration::from_secs(1));

    // AIR-03: Deep NOT recursion rejected with BAD.
    let deep_not = format!("{}ALL", "NOT ".repeat(32));
    c.write_all(format!("A6 SEARCH {deep_not}\r\n").as_bytes())
        .await
        .unwrap();
    let resp = read_available(&mut c).await;
    assert!(resp.contains("A6 BAD"), "expected BAD, got: {resp}");

    // Valid pre-resolved range SEARCH works.
    c.write_all(b"A7 SEARCH 2:4 NOT SEEN\r\nA8 LOGOUT\r\n")
        .await
        .unwrap();
    let resp = read_available(&mut c).await;
    assert!(resp.contains("* SEARCH 2 3 4\r\nA7 OK SEARCH"));

    let _ = shut_tx.send(true);
}

#[test]
fn air_04_active_attachment_bypasses_and_multipart_digest_blocked() {
    // 1. UTF-8 BOM bypass.
    assert!(is_active_attachment(
        "application/octet-stream",
        "file.bin",
        "\u{FEFF}<svg onload=alert(1)>".as_bytes()
    ));

    // 2. 512-byte UTF-8 char boundary split bypass.
    let split_payload = format!("<svg onload=alert(1)>{}é", " ".repeat(490));
    assert!(is_active_attachment(
        "application/octet-stream",
        "file.bin",
        split_payload.as_bytes()
    ));

    // 3. Leading comment, leading >512B whitespace, HTML fragment, UTF-16 BOM.
    assert!(is_active_attachment(
        "application/octet-stream",
        "file.bin",
        b"<!-- innocent --><svg onload=alert(1)>"
    ));
    let padded = format!("{}<script>alert(1)</script>", " ".repeat(1000));
    assert!(is_active_attachment(
        "application/octet-stream",
        "file.bin",
        padded.as_bytes()
    ));
    assert!(is_active_attachment(
        "application/octet-stream",
        "file.bin",
        b"<body><img src=https://spy.example/px></body>"
    ));
    let mut utf16le_svg = vec![0xFF, 0xFE];
    for u in "<svg onload=alert(1)>".encode_utf16() {
        utf16le_svg.extend_from_slice(&u.to_le_bytes());
    }
    assert!(is_active_attachment(
        "application/octet-stream",
        "file.bin",
        &utf16le_svg
    ));

    // 4. Previously missing extensions & MIME types.
    for ext in ["a.xml", "a.xht", "a.shtml", "a.css", "a.xsl"] {
        assert!(is_active_attachment("application/octet-stream", ext, b"ok"));
    }
    for ct in [
        "message/global",
        "application/svg+xml",
        "text/css",
        "application/xslt+xml",
        "message/external-body",
        "application/rss+xml",
    ] {
        assert!(is_active_attachment(ct, "file.bin", b"ok"));
    }

    // 5. Inbound validate_and_sanitize_inbound drops all smuggled active attachments.
    let hostile_env = SanitizedEnvelope {
        subject: "Inbound".to_string(),
        body_text: "hi".to_string(),
        attachments: vec![
            SanitizedAttachment {
                filename: "bom.bin".to_string(),
                content_type: "application/octet-stream".to_string(),
                data: "\u{FEFF}<svg onload=alert(1)>".as_bytes().to_vec(),
                sanitized: true,
            },
            SanitizedAttachment {
                filename: "split.bin".to_string(),
                content_type: "application/octet-stream".to_string(),
                data: split_payload.into_bytes(),
                sanitized: true,
            },
            SanitizedAttachment {
                filename: "doc.xml".to_string(),
                content_type: "application/octet-stream".to_string(),
                data: b"plain".to_vec(),
                sanitized: true,
            },
        ],
        coarse_epoch_utc: 100,
        burn_after_read: false,
    };
    let clean = hostile_env.validate_and_sanitize_inbound();
    assert!(clean.attachments.is_empty());

    // 6. multipart/digest implicit message/rfc822 (content_type() == None) is rejected.
    let digest_mime = b"To: <bob@anon.local>\r\n\
        Subject: Digest\r\n\
        MIME-Version: 1.0\r\n\
        Content-Type: multipart/digest; boundary=\"d1\"\r\n\
        \r\n\
        --d1\r\n\
        \r\n\
        Received: from [10.0.0.1]\r\n\
        From: victim@real.isp\r\n\
        Content-Type: text/html\r\n\
        \r\n\
        <script>alert(1)</script>\r\n\
        --d1--\r\n";
    assert!(matches!(
        sanitize_rfc5322(digest_mime, 10, &[]),
        Err(AirlockError::InvalidAttachment(_))
    ));
}

#[test]
fn air_05_html_sanitizer_container_escapes_and_uri_reassembly_blocked() {
    // 1. Self-closing and unquoted trailing-slash non-void HTML containers fail closed.
    assert_eq!(strip_html_to_text("<script/>steal()</script>"), "");
    assert_eq!(
        strip_html_to_text("<script src=https://spy.example/>steal()</script>"),
        ""
    );
    assert_eq!(
        strip_html_to_text("<style/>body{background:red}</style>"),
        ""
    );
    assert_eq!(
        strip_html_to_text("<iframe src=https://spy.example/>HIDDEN</iframe>"),
        ""
    );

    // 2. Namespace-prefixed containers.
    assert_eq!(
        strip_html_to_text("<svg:svg><svg:script>steal()</svg:script></svg:svg>"),
        ""
    );

    // 3. Attribute/comment/nested-style early close inside <svg>.
    assert_eq!(
        strip_html_to_text("<svg><g data-x=\"</svg>\">LEAKED</g></svg>"),
        ""
    );
    assert_eq!(strip_html_to_text("<svg><!-- </svg> -->LEAKED</svg>"), "");
    assert_eq!(
        strip_html_to_text("<svg><style>/* </svg> */</style>LEAKED</svg>"),
        ""
    );

    // 4. Control/NUL/bidi/tab and nested-token reassembly bypasses of active URIs and CSS.
    let split_uris = format!(
        "java\x00script:steal() @im\x00port u\x00rl(https://spy.example/a.css); java\u{200E}script:x() java\tscript:y() u\trl(https://spy.example/b) da\x00ta:text/html,<script>1</script> javaurl(1)script:z() {}{}",
        "u".repeat(20),
        "rl(1)".repeat(20)
    );
    let cleaned = strip_html_to_text(&split_uris);
    let lower = cleaned.to_ascii_lowercase();
    assert!(!lower.contains("javascript:"), "got: {cleaned}");
    assert!(!lower.contains("@import"), "got: {cleaned}");
    assert!(!lower.contains("url("), "got: {cleaned}");
    assert!(!lower.contains("data:text/html"), "got: {cleaned}");
    assert!(!lower.contains("spy.example"), "got: {cleaned}");

    // 5. Legacy/rawtext containers stripped, while normal prose "data: 42" preserved.
    assert_eq!(
        strip_html_to_text(
            "<p>Here is the data: 42</p><noembed>A</noembed><noframes>B</noframes><xmp>C</xmp><textarea>D</textarea><plaintext>E"
        ),
        "Here is the data: 42"
    );
}

#[test]
fn air_06_ssrf_ipv4_mapped_private_nat64_non_decimal_and_scheme_case() {
    let blocked = [
        "http://[::ffff:169.254.169.254]/u/alice",
        "http://[::ffff:127.0.0.1]/u/alice",
        "http://[::ffff:10.0.0.1]/u/alice",
        "http://[::169.254.169.254]/u/alice",
        "http://[64:ff9b::169.254.169.254]/u/alice",
        "http://[64:ff9b:1::1]/u/alice",
        "http://[fec0::1]/u/alice",
        "http://[100::1]/u/alice",
        "http://[2002:a9fe:a9fe::1]/u/alice",
        "http://[2001::1]/u/alice",
        "http://[2001:2::1]/u/alice",
        "http://10.0.0.1/u/alice",
        "http://172.16.0.1/u/alice",
        "http://192.168.1.1/u/alice",
        "http://127.0.0.1/u/alice",
        "http://0.1.2.3/u/alice",
        "http://[::1]/u/alice",
        "http://2852039166/u/alice",
        "http://0xa9fea9fe/u/alice",
        "http://0251.0376.0251.0376/u/alice",
        "http://localhost/u/alice",
        "http://sub.localhost/u/alice",
        "http://[example.com]/u/alice",
        "https://[node.example]:8443/u/alice",
        "http://[93.184.216.34]/u/alice",
        "ftp://node.example/u/alice",
    ];
    for target in blocked {
        assert!(
            sanitize_recipient_target(target).is_none(),
            "SSRF target MUST be rejected: {target}"
        );
    }

    assert_eq!(
        sanitize_recipient_target("HTTPS://Node.Example:8443/u/alice").as_deref(),
        Some("https://node.example:8443/u/alice")
    );
    assert_eq!(
        sanitize_recipient_target("https://93.184.216.34/u/alice").as_deref(),
        Some("https://93.184.216.34/u/alice")
    );
    assert_eq!(
        sanitize_recipient_target("https://[2606:2800:220:1:248:1893:25c8:1946]/u/alice")
            .as_deref(),
        Some("https://[2606:2800:220:1:248:1893:25c8:1946]/u/alice")
    );
}

#[tokio::test]
async fn air_07_imap_mailbox_validation_prevents_trash_wiping_inbox() {
    let backend = MockImapBackend::new(vec![make_msg(1, "alice", "Keep Me", "Important", false)]);
    let srv = ImapAirlockServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        ImapAirlockConfig::new(TEST_TOK).unwrap(),
        backend.clone(),
    )
    .await
    .unwrap();
    let addr = srv.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = srv.run(shut_rx).await;
    });

    let mut c = TcpStream::connect(addr).await.unwrap();
    let _ = read_available(&mut c).await;
    c.write_all(
        format!(
            "A1 LOGIN op {TEST_TOK}\r\n\
             A2 LIST \"\" \"\"\r\n\
             A3 LIST \"\" \"Trash\"\r\n\
             A4 SELECT \"Trash\"\r\n\
             A5 STORE 1:* +FLAGS (\\Deleted)\r\n\
             A6 EXPUNGE\r\n\
             A7 STATUS \"Sent\" (MESSAGES)\r\n\
             A8 LOGOUT\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let resp = read_available(&mut c).await;
    assert!(
        resp.contains("* LIST (\\Noselect) \"/\" \"\""),
        "got: {resp}"
    );
    assert!(resp.contains("A4 NO [TRYCREATE]"), "got: {resp}");
    assert!(resp.contains("A5 NO Select a mailbox first"), "got: {resp}");
    assert!(resp.contains("A7 NO Mailbox does not exist"), "got: {resp}");
    assert_eq!(backend.list_messages().unwrap().len(), 1);

    let _ = shut_tx.send(true);
}

#[tokio::test]
async fn air_08_and_air_09_imap_error_propagation_and_sequence_stability() {
    let backend = MockImapBackend::new(vec![
        make_msg(10, "alice", "Burn1", "SECRET_1", true),
        make_msg(20, "bob", "Keep2", "KEEP_2", false),
        make_msg(30, "carol", "Keep3", "KEEP_3", false),
    ]);
    let srv = ImapAirlockServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        ImapAirlockConfig::new(TEST_TOK).unwrap(),
        backend.clone(),
    )
    .await
    .unwrap();
    let addr = srv.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = srv.run(shut_rx).await;
    });

    // Session 1 and Session 2 both SELECT INBOX with snapshot [10, 20, 30].
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    let _ = read_available(&mut c1).await;
    c1.write_all(format!("A1 LOGIN op {TEST_TOK}\r\nA2 SELECT INBOX\r\n").as_bytes())
        .await
        .unwrap();
    let _ = read_available(&mut c1).await;

    let mut c2 = TcpStream::connect(addr).await.unwrap();
    let _ = read_available(&mut c2).await;
    c2.write_all(format!("B1 LOGIN op {TEST_TOK}\r\nB2 SELECT INBOX\r\n").as_bytes())
        .await
        .unwrap();
    let _ = read_available(&mut c2).await;

    // Session 1 burns UID 10 via FETCH -> MUST emit `* 1 EXPUNGE`.
    c1.write_all(b"A3 FETCH 1 (BODY[])\r\n").await.unwrap();
    let r1 = read_available(&mut c1).await;
    assert!(r1.contains("SECRET_1"), "got: {r1}");
    assert!(r1.contains("* 1 EXPUNGE\r\nA3 OK FETCH"), "got: {r1}");

    // Session 2 has NOT received `* 1 EXPUNGE` yet, so its seq 1 is still UID 10 (gone), NOT UID 20!
    // Sending STORE 1 +FLAGS (\Deleted) + EXPUNGE on Session 2 must NOT shred UID 20!
    c2.write_all(b"B3 STORE 1 +FLAGS (\\Deleted)\r\nB4 EXPUNGE\r\n")
        .await
        .unwrap();
    let r2 = read_available(&mut c2).await;
    assert!(r2.contains("* 1 EXPUNGE"), "got: {r2}");
    let remaining: Vec<u32> = backend
        .list_messages()
        .unwrap()
        .iter()
        .map(|m| m.uid)
        .collect();
    assert_eq!(
        remaining,
        vec![20, 30],
        "UID 20 must NOT be shredded by seq shift"
    );

    // AIR-08: Backend burn failure returns NO and retains deleted_uids.
    backend.fail_burn.store(true, Ordering::Relaxed);
    c1.write_all(b"A4 STORE 1 +FLAGS (\\Deleted)\r\nA5 EXPUNGE\r\n")
        .await
        .unwrap();
    let r_fail = read_available(&mut c1).await;
    assert!(
        r_fail.contains("A5 NO EXPUNGE backend error"),
        "got: {r_fail}"
    );
    assert_eq!(backend.list_messages().unwrap().len(), 2);

    // Once burn recovers, EXPUNGE succeeds using the retained deleted_uids and emits `* 1 EXPUNGE`.
    backend.fail_burn.store(false, Ordering::Relaxed);
    c1.write_all(b"A6 EXPUNGE\r\n").await.unwrap();
    let r_ok = read_available(&mut c1).await;
    assert!(r_ok.contains("* 1 EXPUNGE\r\nA6 OK EXPUNGE"), "got: {r_ok}");
    assert_eq!(backend.list_messages().unwrap().len(), 1);

    // AIR-08: Backend list_summaries error returns NO (never `0 EXISTS`).
    backend.fail_list.store(true, Ordering::Relaxed);
    c1.write_all(b"A7 SELECT INBOX\r\nA8 LOGOUT\r\n")
        .await
        .unwrap();
    let r_list_err = read_available(&mut c1).await;
    assert!(
        r_list_err.contains("A7 NO Mailbox backend unavailable"),
        "got: {r_list_err}"
    );
    assert!(!r_list_err.contains("0 EXISTS"));

    let _ = shut_tx.send(true);
}

#[tokio::test]
async fn air_10_smtp_8bitmime_preservation_and_bare_lf_smuggling_rejected() {
    let (tx, mut rx) = mpsc::channel(8);
    let srv = SmtpAirlockServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        SmtpAirlockConfig::new(TEST_TOK).unwrap(),
        tx,
        Arc::new(|| 55),
    )
    .await
    .unwrap();
    let addr = srv.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = srv.run(shut_rx).await;
    });

    // 1. Raw ISO-8859-1 8BITMIME body (0xE9 = 'é') must NOT be corrupted to U+FFFD.
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    let _ = read_available(&mut c1).await;
    let auth_b64 = BASE64_STD.encode(format!("\0op\0{TEST_TOK}"));
    c1.write_all(
        format!(
            "EHLO localhost\r\nAUTH PLAIN {auth_b64}\r\nMAIL FROM:<a@anon.local>\r\nRCPT TO:<bob@anon.local>\r\nDATA\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let _ = read_available(&mut c1).await;
    let mut iso_msg = b"Subject: Latin1\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: 8bit\r\n\r\nCaf".to_vec();
    iso_msg.push(0xE9); // 'é' in ISO-8859-1 (invalid UTF-8)
    iso_msg.extend_from_slice(b"\r\n.\r\n");
    c1.write_all(&iso_msg).await.unwrap();
    let r1 = read_available(&mut c1).await;
    assert!(r1.contains("250 2.0.0 OK"), "got: {r1}");
    let queued = rx.recv().await.unwrap();
    assert_eq!(queued.envelope.body_text, "Café");
    drop(c1);

    // 2. Bare-LF `.\n` SMTP smuggling rejected with 554 and zero smuggled messages queued.
    let mut c2 = TcpStream::connect(addr).await.unwrap();
    let _ = read_available(&mut c2).await;
    c2.write_all(
        format!(
            "EHLO localhost\r\nAUTH PLAIN {auth_b64}\r\nMAIL FROM:<a@anon.local>\r\nRCPT TO:<bob@anon.local>\r\nDATA\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let _ = read_available(&mut c2).await;
    c2.write_all(
        b"Subject: First\r\n\r\nBody\n.\nMAIL FROM:<evil@anon.local>\r\nRCPT TO:<mallory@anon.local>\r\nDATA\r\nSubject: Smuggled\r\n\r\npwn\r\n.\r\n",
    )
    .await
    .unwrap();
    let r2 = read_available(&mut c2).await;
    assert!(r2.contains("554 5.6.0 Bare LF/CR"), "got: {r2}");
    assert!(rx.try_recv().is_err(), "no smuggled mail may be queued");

    let _ = shut_tx.send(true);
}

#[tokio::test]
async fn air_11_empty_line_dos_auth_noop_reset_and_smtp_queue_timeout() {
    // 1. Unauthenticated IMAP empty lines disconnect after 3 empty lines; NOOP does not reset auth failures.
    let backend = MockImapBackend::new(vec![]);
    let imap = ImapAirlockServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        ImapAirlockConfig::new(TEST_TOK).unwrap(),
        backend,
    )
    .await
    .unwrap();
    let imap_addr = imap.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = imap.run(shut_rx).await;
    });

    let mut c_empty = TcpStream::connect(imap_addr).await.unwrap();
    let _ = read_available(&mut c_empty).await;
    c_empty.write_all(b"\r\n\r\n\r\nA1 NOOP\r\n").await.unwrap();
    let resp = read_available(&mut c_empty).await;
    assert!(
        !resp.contains("A1 OK"),
        "3 unauthenticated empty lines must close socket, got: {resp}"
    );

    let mut c_brute = TcpStream::connect(imap_addr).await.unwrap();
    let _ = read_available(&mut c_brute).await;
    c_brute
        .write_all(
            format!(
                "A1 LOGIN op wrong1\r\nA2 NOOP\r\nA3 LOGIN op wrong2\r\nA4 CAPABILITY\r\nA5 LOGIN op wrong3\r\nA6 LOGIN op {TEST_TOK}\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let resp = read_available(&mut c_brute).await;
    assert!(
        !resp.contains("A6 OK"),
        "NOOP/CAPABILITY must not reset auth failure limit, got: {resp}"
    );

    // 2. Full bounded SMTP mpsc queue returns 451 after timeout instead of hanging indefinitely.
    let (tx, _rx_held) = mpsc::channel(1);
    tx.send(anonmail_airlock::smtp_local::QueuedSmtpMail {
        recipients: vec!["bob".to_string()],
        envelope: SanitizedEnvelope {
            subject: "fill".to_string(),
            body_text: "fill".to_string(),
            attachments: vec![],
            coarse_epoch_utc: 1,
            burn_after_read: false,
        },
    })
    .await
    .unwrap();
    let mut smtp_cfg = SmtpAirlockConfig::new(TEST_TOK).unwrap();
    smtp_cfg.idle_timeout = Duration::from_millis(120);
    let smtp =
        SmtpAirlockServer::bind("127.0.0.1:0".parse().unwrap(), smtp_cfg, tx, Arc::new(|| 1))
            .await
            .unwrap();
    let smtp_addr = smtp.local_addr();
    let smtp_shut = shut_tx.subscribe();
    tokio::spawn(async move {
        let _ = smtp.run(smtp_shut).await;
    });

    let mut sc = TcpStream::connect(smtp_addr).await.unwrap();
    let _ = read_available(&mut sc).await;
    let auth_b64 = BASE64_STD.encode(format!("\0op\0{TEST_TOK}"));
    sc.write_all(
        format!(
            "AUTH PLAIN {auth_b64}\r\nMAIL FROM:<a@anon.local>\r\nRCPT TO:<bob@anon.local>\r\nDATA\r\nSubject: Hi\r\n\r\nBody\r\n.\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(220)).await;
    let resp = read_available(&mut sc).await;
    assert!(
        resp.contains("451 4.4.2"),
        "expected queue timeout 451, got: {resp}"
    );

    let _ = shut_tx.send(true);
}

#[test]
fn air_12_png_jpeg_structural_hardening_and_magic_ct_consistency() {
    // 1. Duplicate PNG IHDR rejected.
    let mut dup_ihdr = b"\x89PNG\r\n\x1a\n".to_vec();
    let ok_ihdr = [0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0];
    push_png_chunk(&mut dup_ihdr, b"IHDR", &ok_ihdr);
    push_png_chunk(&mut dup_ihdr, b"IHDR", b"SMUGGLED_EXIF_PAYLOAD_1234567890");
    push_png_chunk(&mut dup_ihdr, b"IDAT", b"PIXELS");
    push_png_chunk(&mut dup_ihdr, b"IEND", &[]);
    assert!(matches!(
        scrub_png_metadata(&dup_ihdr),
        Err(AirlockError::InvalidAttachment(_))
    ));

    // 2. PNG decompression bomb (100,000 x 100,000) rejected.
    let mut bomb_png = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut bomb_ihdr = [0u8; 13];
    bomb_ihdr[0..4].copy_from_slice(&100_000u32.to_be_bytes());
    bomb_ihdr[4..8].copy_from_slice(&100_000u32.to_be_bytes());
    bomb_ihdr[8] = 8;
    bomb_ihdr[9] = 6;
    push_png_chunk(&mut bomb_png, b"IHDR", &bomb_ihdr);
    push_png_chunk(&mut bomb_png, b"IDAT", b"PIXELS");
    push_png_chunk(&mut bomb_png, b"IEND", &[]);
    assert!(matches!(
        scrub_png_metadata(&bomb_png),
        Err(AirlockError::InvalidAttachment(_))
    ));

    // 3. JPEG oversized DRI (0xFF 0xDD len=10) rejected.
    let mut bad_dri = vec![0xFF, 0xD8, 0xFF, 0xDD, 0x00, 0x0A];
    bad_dri.extend_from_slice(b"SMUGGLED");
    bad_dri.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0xAA, 0xFF, 0xD9]);
    assert!(matches!(
        scrub_jpeg_metadata(&bad_dri),
        Err(AirlockError::InvalidAttachment(_))
    ));

    // 4. JPEG invalid `0xFF 0xFF 0x00` inside SOS entropy scan rejected.
    let bad_fill_zero = vec![
        0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0x12, 0xFF, 0xFF, 0x00, 0x34, 0xFF, 0xD9,
    ];
    assert!(matches!(
        scrub_jpeg_metadata(&bad_fill_zero),
        Err(AirlockError::InvalidAttachment(_))
    ));

    // 5. Magic vs Content-Type mismatch (`image/png` with JPEG bytes) rejected.
    let jpeg = valid_minimal_jpeg();
    let mismatch_env = SanitizedEnvelope {
        subject: "Mismatch".to_string(),
        body_text: "hi".to_string(),
        attachments: vec![
            SanitizedAttachment {
                filename: "fake.png".to_string(),
                content_type: "image/png".to_string(),
                data: jpeg,
                sanitized: true,
            },
            SanitizedAttachment {
                filename: "doc.webp".to_string(),
                content_type: "image/webp".to_string(),
                data: b"RIFF....WEBPVP8 ".to_vec(),
                sanitized: true, // lies about sanitized; must be forced false
            },
        ],
        coarse_epoch_utc: 100,
        burn_after_read: false,
    };
    let clean = mismatch_env.validate_and_sanitize_inbound();
    assert_eq!(clean.attachments.len(), 1);
    assert_eq!(clean.attachments[0].content_type, "image/webp");
    assert!(!clean.attachments[0].sanitized);
}

#[test]
fn air_13_mime_inline_images_mixed_plain_html_and_all_to_cc() {
    let png_b64 = BASE64_STD.encode(valid_1x1_png());
    let mime = format!(
        "To: <alice@anon.local>\r\n\
         To: <bob@anon.local>\r\n\
         Cc: <carol@anon.local>\r\n\
         Cc: <dave@anon.local>\r\n\
         Subject: Mixed\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"m1\"\r\n\
         \r\n\
         --m1\r\n\
         Content-Type: text/plain\r\n\
         \r\n\
         Part One\r\n\
         --m1\r\n\
         Content-Type: text/html\r\n\
         \r\n\
         <p>Part Two HTML</p><script>bad()</script>\r\n\
         --m1\r\n\
         Content-Type: image/png; name=\"shot.png\"\r\n\
         Content-Disposition: inline; filename=\"shot.png\"\r\n\
         Content-Transfer-Encoding: base64\r\n\
         \r\n\
         {png_b64}\r\n\
         --m1--\r\n"
    );
    let (rcpts, env) = sanitize_rfc5322(mime.as_bytes(), 10, &[]).unwrap();
    assert_eq!(rcpts, vec!["alice", "bob", "carol", "dave"]);
    assert!(env.body_text.contains("Part One"));
    assert!(env.body_text.contains("Part Two HTML"));
    assert!(!env.body_text.contains("bad()"));
    assert_eq!(env.attachments.len(), 1);
    assert_eq!(env.attachments[0].filename, "shot.png");
    assert!(env.attachments[0].sanitized);
}

#[tokio::test]
async fn air_14_and_air_15_imap_fetch_and_search_protocol_fixes() {
    let mut burn_msg = make_msg(
        1,
        "alice",
        "Café meeting",
        "Burnable secret payload body!",
        true,
    );
    burn_msg.envelope.attachments.push(SanitizedAttachment {
        filename: "shot.png".to_string(),
        content_type: "image/png".to_string(),
        data: valid_1x1_png(),
        sanitized: true,
    });
    let mut msgs = vec![burn_msg];
    for uid in 2..=80 {
        let mut m = make_msg(uid, "bob", &format!("Item {uid}"), "text", false);
        m.seen = true;
        msgs.push(m);
    }
    let backend = MockImapBackend::new(msgs);
    let srv = ImapAirlockServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        ImapAirlockConfig::new(TEST_TOK).unwrap(),
        backend.clone(),
    )
    .await
    .unwrap();
    let addr = srv.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = srv.run(shut_rx).await;
    });

    // AIR-15: Synchronizing literal `{N}` login.
    let mut c = TcpStream::connect(addr).await.unwrap();
    let _ = read_available(&mut c).await;
    c.write_all(b"L1 LOGIN {2}\r\n").await.unwrap();
    let cont1 = read_available(&mut c).await;
    assert!(
        cont1.starts_with("+ "),
        "expected continuation, got: {cont1}"
    );
    c.write_all(format!("op {{{}}}\r\n", TEST_TOK.len()).as_bytes())
        .await
        .unwrap();
    let cont2 = read_available(&mut c).await;
    assert!(
        cont2.starts_with("+ "),
        "expected continuation 2, got: {cont2}"
    );
    c.write_all(format!("{TEST_TOK}\r\n").as_bytes())
        .await
        .unwrap();
    let login_resp = read_available(&mut c).await;
    assert!(login_resp.contains("L1 OK LOGIN"), "got: {login_resp}");

    c.write_all(b"S1 SELECT INBOX\r\n").await.unwrap();
    let _ = read_available(&mut c).await;

    // AIR-14: HEADER.FIELDS.NOT works cleanly with balanced label.
    c.write_all(b"F1 FETCH 1 (BODY.PEEK[HEADER.FIELDS.NOT (DATE)])\r\n")
        .await
        .unwrap();
    let r = read_available(&mut c).await;
    assert!(r.contains("BODY[HEADER.FIELDS.NOT (DATE)]"), "got: {r}");
    assert!(r.contains("From: <alice@anon.local>"), "got: {r}");
    assert!(!r.contains("\r\nDate:"), "Date must be excluded: {r}");

    // AIR-14: Unknown section BODY[1.MIME] returns BAD and does NOT burn.
    c.write_all(b"F2 FETCH 1 (BODY[1.MIME])\r\n").await.unwrap();
    let r = read_available(&mut c).await;
    assert!(r.contains("F2 BAD"), "got: {r}");
    assert_eq!(backend.list_messages().unwrap().len(), 80);

    // AIR-14: Partial fetch BODY[]<0.16> slices exact 16 bytes and does NOT prematurely burn.
    c.write_all(b"F3 FETCH 1 (BODY[]<0.16>)\r\n").await.unwrap();
    let r = read_available(&mut c).await;
    assert!(r.contains("BODY[]<0> {16}\r\nFrom: <alice@ano"), "got: {r}");
    assert_eq!(
        backend.list_messages().unwrap().len(),
        80,
        "incomplete partial fetch must not burn message"
    );

    // AIR-14: BODYSTRUCTURE emits BODYSTRUCTURE token and exposes PNG attachment.
    c.write_all(b"F4 FETCH 1 (BODYSTRUCTURE ENVELOPE)\r\n")
        .await
        .unwrap();
    let r = read_available(&mut c).await;
    assert!(r.contains("BODYSTRUCTURE ("), "got: {r}");
    assert!(r.contains("\"IMAGE\" \"PNG\""), "got: {r}");
    assert!(r.contains("\"FILENAME\" \"shot.png\""), "got: {r}");
    assert!(r.contains("\"MIXED\""), "got: {r}");
    // AIR-16: Non-ASCII subject in ENVELOPE must be RFC 2047 ASCII.
    assert!(
        r.contains("=?UTF-8?B?"),
        "expected RFC 2047 subject in ENVELOPE, got: {r}"
    );

    // AIR-15: UTF-8 quoted SEARCH SUBJECT "café" matches, and OLD / UNFLAGGED include \Deleted & \Seen.
    c.write_all("Q1 SEARCH SUBJECT \"café\"\r\n".as_bytes())
        .await
        .unwrap();
    let r = read_available(&mut c).await;
    assert!(r.contains("* SEARCH 1\r\nQ1 OK SEARCH"), "got: {r}");

    c.write_all(b"Q2 STORE 2 +FLAGS (\\Deleted)\r\nQ3 SEARCH 2 OLD UNFLAGGED UNANSWERED\r\n")
        .await
        .unwrap();
    let r = read_available(&mut c).await;
    assert!(r.contains("* SEARCH 2\r\nQ3 OK SEARCH"), "got: {r}");

    // AIR-15: 75 discrete comma-separated UIDs are NOT truncated at 64.
    let uid_list: String = (2..=76)
        .map(|u| u.to_string())
        .collect::<Vec<_>>()
        .join(",");
    c.write_all(format!("F5 UID FETCH {uid_list} (UID)\r\n").as_bytes())
        .await
        .unwrap();
    let r = read_available(&mut c).await;
    assert!(
        r.contains("UID 76"),
        "75th segment must not be dropped, got: {r}"
    );

    // >1024 segments rejected explicitly with BAD (never silently truncated).
    let huge_list = vec!["1"; 1030].join(",");
    c.write_all(format!("F6 UID FETCH {huge_list} (UID)\r\nF7 LOGOUT\r\n").as_bytes())
        .await
        .unwrap();
    let r = read_available(&mut c).await;
    assert!(r.contains("F6 BAD"), "got: {r}");

    let _ = shut_tx.send(true);
}

#[test]
fn air_16_and_sysx_03_base64_wrap_rfc2047_bidi_epoch_and_sanitized_header() {
    let env = SanitizedEnvelope {
        subject: "Café \u{061C}Report".to_string(),
        body_text: "Hello \u{061C}world".to_string(),
        attachments: vec![
            SanitizedAttachment {
                filename: "big.png".to_string(),
                content_type: "image/png".to_string(),
                data: vec![0x42; 7_000],
                sanitized: true,
            },
            SanitizedAttachment {
                filename: "doc.pdf".to_string(),
                content_type: "application/pdf".to_string(),
                data: b"%PDF-1.7".to_vec(),
                sanitized: true, // render_local_rfc5322 must still mark PDF unsanitized
            },
        ],
        coarse_epoch_utc: u64::MAX,
        burn_after_read: false,
    };

    let rendered = render_local_rfc5322(1, "alice", &env, 30_000);
    assert!(
        !rendered.contains('\u{061C}'),
        "U+061C ALM must be stripped"
    );
    assert!(
        rendered.contains("9999 23:59:59 +0000"),
        "year must clamp to 4 digits: {rendered}"
    );
    assert!(
        rendered.contains("Subject: =?UTF-8?B?"),
        "non-ASCII Subject must use RFC 2047"
    );
    assert!(rendered.contains("X-AnonMail-Sanitized: true\r\n"));
    assert!(rendered.contains("X-AnonMail-Sanitized: false\r\n"));
    for line in rendered.split("\r\n") {
        assert!(
            line.len() <= 256,
            "every line (including wrapped base64) must stay well below 998 chars, got len {}",
            line.len()
        );
    }
}

#[tokio::test]
async fn air_17_sysx_01_and_desk_04_shutdown_drains_arc_watch_drop_and_esmtp() {
    // 1. Weak tokens (< 16 bytes) rejected with WeakAuthToken.
    assert!(matches!(
        ImapAirlockConfig::new("short-tok"),
        Err(AirlockError::WeakAuthToken(MIN_AUTH_TOKEN_LEN))
    ));
    assert!(matches!(
        SmtpAirlockConfig::new("short-tok"),
        Err(AirlockError::WeakAuthToken(MIN_AUTH_TOKEN_LEN))
    ));

    // 2. SYSX-01 / DESK-01: Live idling IMAP client is terminated on shutdown and Arc<Backend>
    // drops to strong_count == 1 immediately when ImapAirlockServer::run returns.
    let backend = MockImapBackend::new(vec![make_msg(1, "alice", "Hi", "Secret", false)]);
    let srv = ImapAirlockServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        ImapAirlockConfig::new(TEST_TOK).unwrap(),
        backend.clone(),
    )
    .await
    .unwrap();
    let addr = srv.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    let handle = tokio::spawn(async move { srv.run(shut_rx).await });

    let mut client = TcpStream::connect(addr).await.unwrap();
    let _ = read_available(&mut client).await;
    client
        .write_all(format!("A1 LOGIN op {TEST_TOK}\r\nA2 SELECT INBOX\r\n").as_bytes())
        .await
        .unwrap();
    let _ = read_available(&mut client).await;
    assert!(Arc::strong_count(&backend) >= 2);

    let _ = shut_tx.send(true);
    tokio::time::timeout(Duration::from_secs(1), handle)
        .await
        .expect("IMAP server must exit promptly on shutdown")
        .unwrap()
        .unwrap();
    assert_eq!(
        Arc::strong_count(&backend),
        1,
        "all IMAP client tasks must drop backend Arc before run() returns"
    );
    drop(client);

    // 3. DESK-04: Dropping watch::Sender without sending `true` exits cleanly (no busy-spin).
    let (tx, _rx) = mpsc::channel(4);
    let smtp = SmtpAirlockServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        SmtpAirlockConfig::new(TEST_TOK).unwrap(),
        tx,
        Arc::new(|| 1),
    )
    .await
    .unwrap();
    let smtp_addr = smtp.local_addr();
    let (smtp_shut_tx, smtp_shut_rx) = watch::channel(false);
    let smtp_handle = tokio::spawn(async move { smtp.run(smtp_shut_rx).await });

    // Also test RFC 4954 AUTH LOGIN <initial_user> and RFC 1870 MAIL FROM SIZE= enforcement.
    let mut sc = TcpStream::connect(smtp_addr).await.unwrap();
    let _ = read_available(&mut sc).await;
    let user_b64 = BASE64_STD.encode("op");
    let pass_b64 = BASE64_STD.encode(TEST_TOK);
    sc.write_all(format!("AUTH LOGIN {user_b64}\r\n").as_bytes())
        .await
        .unwrap();
    let r = read_available(&mut sc).await;
    assert!(
        r.contains("334 UGFzc3dvcmQ6"),
        "initial AUTH LOGIN skips user prompt, got: {r}"
    );
    sc.write_all(format!("{pass_b64}\r\n").as_bytes())
        .await
        .unwrap();
    let r = read_available(&mut sc).await;
    assert!(r.contains("235 2.7.0"), "got: {r}");
    sc.write_all(b"MAIL FROM:<a@anon.local> SIZE=99999999\r\n")
        .await
        .unwrap();
    let r = read_available(&mut sc).await;
    assert!(
        r.contains("552 5.3.4"),
        "oversized SIZE= must be rejected with 552, got: {r}"
    );

    drop(smtp_shut_tx);
    tokio::time::timeout(Duration::from_secs(1), smtp_handle)
        .await
        .expect("SMTP server must exit cleanly when watch::Sender is dropped")
        .unwrap()
        .unwrap();
}

async fn read_available_bytes(stream: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_millis(80), stream.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => out.extend_from_slice(&tmp[..n]),
            _ => break,
        }
    }
    out
}

#[tokio::test]
async fn air_14_folded_rfc2047_header_fields_and_exact_utf8_octet_partial_fetch() {
    let long_utf8_subject = "Café ".repeat(12); // 72 UTF-8 bytes -> folded across 2 RFC 2047 lines
    let utf8_body = "é🚀ok"; // [0xC3, 0xA9, 0xF0, 0x9F, 0x9A, 0x80, b'o', b'k'] (8 bytes)
    let backend = MockImapBackend::new(vec![make_msg(
        1,
        "alice",
        &long_utf8_subject,
        utf8_body,
        false,
    )]);
    let srv = ImapAirlockServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        ImapAirlockConfig::new(TEST_TOK).unwrap(),
        backend,
    )
    .await
    .unwrap();
    let addr = srv.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = srv.run(shut_rx).await;
    });

    let mut c = TcpStream::connect(addr).await.unwrap();
    let _ = read_available(&mut c).await;
    c.write_all(format!("A1 LOGIN op {TEST_TOK}\r\nA2 SELECT INBOX\r\n").as_bytes())
        .await
        .unwrap();
    let _ = read_available(&mut c).await;

    // 1. Folded RFC 2047 Subject continuation lines MUST be preserved by HEADER.FIELDS (SUBJECT)
    // and HEADER.FIELDS.NOT (DATE), and excluded together by HEADER.FIELDS.NOT (SUBJECT).
    c.write_all(b"H1 FETCH 1 (BODY.PEEK[HEADER.FIELDS (SUBJECT)])\r\n")
        .await
        .unwrap();
    let h1 = read_available(&mut c).await;
    assert!(
        h1.contains("Subject: =?UTF-8?B?") && h1.contains("\r\n =?UTF-8?B?"),
        "folded RFC 2047 continuation line must be retained, got: {h1}"
    );

    c.write_all(b"H2 FETCH 1 (BODY.PEEK[HEADER.FIELDS.NOT (SUBJECT)])\r\n")
        .await
        .unwrap();
    let h2 = read_available(&mut c).await;
    assert!(
        !h2.contains("=?UTF-8?B?"),
        "folded Subject continuation must also be excluded by HEADER.FIELDS.NOT (SUBJECT), got: {h2}"
    );

    // 2. Partial fetches split mid-UTF-8-char MUST return exact octet lengths without duplication.
    c.write_all(b"P1 FETCH 1 (BODY.PEEK[TEXT]<0.3>)\r\n")
        .await
        .unwrap();
    let p1 = read_available_bytes(&mut c).await;
    let marker1 = b"BODY[TEXT]<0> {3}\r\n";
    let pos1 = p1
        .windows(marker1.len())
        .position(|w| w == marker1)
        .expect("expected exact 3-byte literal marker");
    let chunk1 = &p1[pos1 + marker1.len()..pos1 + marker1.len() + 3];

    c.write_all(b"P2 FETCH 1 (BODY.PEEK[TEXT]<3.5>)\r\nP3 LOGOUT\r\n")
        .await
        .unwrap();
    let p2 = read_available_bytes(&mut c).await;
    let marker2 = b"BODY[TEXT]<3> {5}\r\n";
    let pos2 = p2
        .windows(marker2.len())
        .position(|w| w == marker2)
        .expect("expected exact 5-byte literal marker");
    let chunk2 = &p2[pos2 + marker2.len()..pos2 + marker2.len() + 5];

    let mut reassembled = Vec::new();
    reassembled.extend_from_slice(chunk1);
    reassembled.extend_from_slice(chunk2);
    assert_eq!(
        reassembled.as_slice(),
        utf8_body.as_bytes(),
        "concatenated partial octet slices must match exact UTF-8 payload without duplication"
    );

    let _ = shut_tx.send(true);
}

#[test]
fn air_18_recipient_target_double_dot_fuzz_regression_and_bidi_text_attachment() {
    // Exact CI fuzz crash reproducer ("v..A" = [118, 46, 46, 65]) plus related ".." traversal forms.
    for bad in [
        "v..A",
        "v.!.A",
        "a..b",
        "a..b@anon.local",
        "a..b@node.example",
        "a.!.b@node.example",
        "https://node.example/u/v..A",
        "..@anon.local",
    ] {
        assert!(
            sanitize_recipient_target(bad).is_none(),
            "recipient target with `..` must be rejected: {bad}"
        );
    }
    assert!(sanitize_petname("v..A").is_none());
    assert!(sanitize_petname("v.!.A").is_none());
    assert_eq!(
        sanitize_petname("alice.smith"),
        Some("alice.smith".to_string())
    );
    assert!(!sanitize_alias("v..A").contains(".."));
    assert_eq!(sanitize_alias("v..A"), "v.a");
    assert_eq!(sanitize_alias("..."), "unknown");

    // Bidi-prefixed text/plain active attachment cannot survive normalization into `<svg`.
    assert!(is_active_attachment(
        "text/plain",
        "note.txt",
        "\u{200E}<svg onload=alert(1)>".as_bytes()
    ));
    let bidi_env = SanitizedEnvelope {
        subject: "Bidi".to_string(),
        body_text: "ok".to_string(),
        attachments: vec![SanitizedAttachment {
            filename: "note.txt".to_string(),
            content_type: "text/plain".to_string(),
            data: "\u{200E}<svg onload=alert(1)>".as_bytes().to_vec(),
            sanitized: false,
        }],
        coarse_epoch_utc: 10,
        burn_after_read: false,
    };
    assert!(bidi_env
        .validate_and_sanitize_inbound()
        .attachments
        .is_empty());

    // Exercise recipient_target fuzz invariants across tricky valid & adversarial inputs.
    let corpus = [
        "v..A",
        "v.!.A",
        "127.0.0.1@node.example",
        "169.254.169.254@node.example",
        "https://node.example/u/169.254.169.254",
        "https://node.example/u/127.0.0.1",
        "https://127.0.0.1.example.com/u/alice",
        "169.254.169.254",
        "http://169.254.169.254/u/alice",
        "http://[::1]/u/alice",
        "http://[::ffff:169.254.169.254]/u/alice",
        "https://[2606:2800:220:1:248:1893:25c8:1946]:8443/u/alice",
        "alice@node.example:9000",
        "alice.bob_1-2",
        "",
        "...",
    ];
    for text in corpus {
        let fname = sanitize_filename(Some(text), 1);
        assert!(!fname.is_empty() && fname.len() <= 128);
        assert!(!fname.contains(".."));
        let hdr = sanitize_header_value(text, 256);
        assert!(hdr.chars().count() <= 256);
        if let Some(target) = sanitize_recipient_target(text) {
            assert!(!target.bytes().any(|b| b <= 0x20 || b >= 0x7F));
            assert!(!target.contains(".."));
            let authority = if let Some(rest) = target
                .strip_prefix("http://")
                .or_else(|| target.strip_prefix("https://"))
            {
                rest.split_once('/').map(|(auth, _)| auth)
            } else {
                target.split_once('@').map(|(_, dom)| dom)
            };
            if let Some(auth) = authority {
                let host = if let Some(rest) = auth.strip_prefix('[') {
                    rest.split_once(']').map(|(h, _)| h).unwrap_or(auth)
                } else {
                    auth.rsplit_once(':').map(|(h, _)| h).unwrap_or(auth)
                };
                assert_ne!(host, "169.254.169.254");
                assert_ne!(host, "127.0.0.1");
                assert_ne!(host, "::1");
            }
        }
    }
}
