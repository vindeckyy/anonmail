use anonmail_airlock::{
    imap_local::{
        ImapAirlockConfig, ImapAirlockServer, ImapMailboxBackend, ImapMessageSummary,
        ImapStoredMessage,
    },
    sanitizer::{
        render_local_rfc5322, sanitize_filename, sanitize_recipient_target, sanitize_rfc5322,
        scrub_jpeg_metadata, scrub_png_metadata, strip_html_to_text, SanitizedAttachment,
        SanitizedEnvelope,
    },
    smtp_local::{SmtpAirlockConfig, SmtpAirlockServer},
    AirlockError,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, watch},
};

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

struct CountingImapBackend {
    epoch_ms: u64,
    msgs: Mutex<Vec<ImapStoredMessage>>,
    get_message_calls: AtomicUsize,
}

impl CountingImapBackend {
    fn new(epoch_ms: u64, msgs: Vec<ImapStoredMessage>) -> Arc<Self> {
        Arc::new(Self {
            epoch_ms,
            msgs: Mutex::new(msgs),
            get_message_calls: AtomicUsize::new(0),
        })
    }
}

impl ImapMailboxBackend for CountingImapBackend {
    fn epoch_duration_ms(&self) -> u64 {
        self.epoch_ms
    }

    fn list_messages(&self) -> Result<Vec<ImapStoredMessage>, String> {
        Ok(self.msgs.lock().unwrap().clone())
    }

    fn list_summaries(&self) -> Result<Vec<ImapMessageSummary>, String> {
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

    fn get_message(&self, uid: u32) -> Result<Option<ImapStoredMessage>, String> {
        self.get_message_calls.fetch_add(1, Ordering::Relaxed);
        Ok(self
            .msgs
            .lock()
            .unwrap()
            .iter()
            .find(|m| m.uid == uid)
            .cloned())
    }

    fn mark_seen(&self, uids: &[u32]) -> Result<(), String> {
        let mut g = self.msgs.lock().unwrap();
        for m in g.iter_mut() {
            if uids.contains(&m.uid) {
                m.seen = true;
            }
        }
        Ok(())
    }

    fn mark_unseen(&self, uids: &[u32]) -> Result<(), String> {
        let mut g = self.msgs.lock().unwrap();
        for m in g.iter_mut() {
            if uids.contains(&m.uid) {
                m.seen = false;
            }
        }
        Ok(())
    }

    fn burn_uids(&self, uids: &[u32]) -> Result<usize, String> {
        let mut g = self.msgs.lock().unwrap();
        let before = g.len();
        g.retain(|m| !uids.contains(&m.uid));
        Ok(before - g.len())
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

fn sample_imap_msg(
    uid: u32,
    petname: &str,
    subject: &str,
    body: &str,
    burn: bool,
) -> ImapStoredMessage {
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

#[tokio::test]
async fn finding_21_imap_examine_peek_and_select_burn_semantics() {
    let backend = CountingImapBackend::new(
        30_000,
        vec![
            sample_imap_msg(10, "alice", "Burn Once", "EPHEMERAL_SECRET_BODY", true),
            sample_imap_msg(20, "bob", "Regular Mail", "NORMAL_BODY", false),
        ],
    );
    let cfg = ImapAirlockConfig::new("f21-token-0123456789").unwrap();
    let srv = ImapAirlockServer::bind("127.0.0.1:0".parse().unwrap(), cfg, backend.clone())
        .await
        .unwrap();
    let addr = srv.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = srv.run(shut_rx).await;
    });

    let mut c = TcpStream::connect(addr).await.unwrap();
    let _ = read_available(&mut c).await;

    // Login and open mailbox read-only via EXAMINE.
    c.write_all(b"A1 LOGIN op f21-token-0123456789\r\nA2 EXAMINE INBOX\r\n")
        .await
        .unwrap();
    let resp = read_available(&mut c).await;
    assert!(resp.contains("A1 OK LOGIN"));
    assert!(resp.contains("[READ-ONLY] EXAMINE"));

    // FETCH BODY[], STORE, EXPUNGE, and CLOSE in EXAMINE mode must NEVER mark seen or burn.
    c.write_all(
        b"A3 FETCH 1:* (BODY[])\r\nA4 STORE 1 +FLAGS (\\Deleted)\r\nA5 EXPUNGE\r\nA6 CLOSE\r\n",
    )
    .await
    .unwrap();
    let resp = read_available(&mut c).await;
    assert!(resp.contains("EPHEMERAL_SECRET_BODY"));
    assert!(resp.contains("A4 NO Mailbox is read-only"));
    assert!(resp.contains("A5 NO Mailbox is read-only"));
    assert!(resp.contains("A6 OK CLOSE"));
    {
        let msgs = backend.list_messages().unwrap();
        assert_eq!(msgs.len(), 2);
        assert!(!msgs[0].seen && !msgs[1].seen);
    }

    // SELECT + BODY.PEEK[] must NOT mark seen and must NOT burn.
    c.write_all(b"B1 SELECT INBOX\r\nB2 FETCH 1 (BODY.PEEK[])\r\n")
        .await
        .unwrap();
    let resp = read_available(&mut c).await;
    assert!(resp.contains("[READ-WRITE] SELECT"));
    assert!(resp.contains("EPHEMERAL_SECRET_BODY"));
    {
        let msgs = backend.list_messages().unwrap();
        assert_eq!(msgs.len(), 2);
        assert!(!msgs[0].seen);
    }

    // Non-peek FETCH BODY[] in SELECT mode delivers once and immediately burns burn_after_read msg.
    c.write_all(b"B3 FETCH 1 (BODY[])\r\n").await.unwrap();
    let resp = read_available(&mut c).await;
    assert!(resp.contains("EPHEMERAL_SECRET_BODY"));
    {
        let msgs = backend.list_messages().unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].uid, 20);
        assert!(!msgs[0].seen);
    }

    // Non-peek FETCH BODY[] on non-burn message marks it seen without burning.
    c.write_all(b"B4 FETCH 1 (BODY[])\r\nB5 LOGOUT\r\n")
        .await
        .unwrap();
    let resp = read_available(&mut c).await;
    assert!(resp.contains("NORMAL_BODY"));
    {
        let msgs = backend.list_messages().unwrap();
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].seen);
    }

    let _ = shut_tx.send(true);
}

#[tokio::test]
async fn finding_22_smtp_and_imap_mandatory_auth_and_http_smuggling_rejection() {
    assert!(matches!(
        SmtpAirlockConfig::new(""),
        Err(AirlockError::EmptyAuthToken)
    ));
    assert!(matches!(
        ImapAirlockConfig::new(""),
        Err(AirlockError::EmptyAuthToken)
    ));

    let (tx, mut rx) = mpsc::channel(8);
    let smtp = SmtpAirlockServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        SmtpAirlockConfig::new("smtp-tok-99-0123456789").unwrap(),
        tx,
        Arc::new(|| 42),
    )
    .await
    .unwrap();
    let smtp_addr = smtp.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = smtp.run(shut_rx).await;
    });

    // Unauthenticated SMTP commands rejected with 530; wrong AUTH rejected with 535.
    let mut sc = TcpStream::connect(smtp_addr).await.unwrap();
    let _ = read_available(&mut sc).await;
    sc.write_all(b"MAIL FROM:<x@anon.local>\r\n").await.unwrap();
    assert!(read_available(&mut sc).await.contains("530"));
    let bad_auth = BASE64_STD.encode(b"\0op\0wrong-token");
    sc.write_all(format!("AUTH PLAIN {bad_auth}\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_available(&mut sc).await.contains("535"));

    // Cross-origin browser HTTP POST smuggling closes SMTP connection immediately with zero queued mail.
    let mut http_smtp = TcpStream::connect(smtp_addr).await.unwrap();
    let _ = read_available(&mut http_smtp).await;
    http_smtp
        .write_all(
            b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\n\r\nRCPT TO:<alice>\r\nDATA\r\nSubject: forged\r\n\r\npwn\r\n.\r\n",
        )
        .await
        .unwrap();
    let reply = read_available(&mut http_smtp).await;
    assert!(
        reply.is_empty(),
        "HTTP smuggling should drop socket silently, got: {reply}"
    );
    assert!(rx.try_recv().is_err());

    // Valid AUTH LOGIN succeeds end-to-end.
    let mut login_sc = TcpStream::connect(smtp_addr).await.unwrap();
    let _ = read_available(&mut login_sc).await;
    login_sc.write_all(b"EHLO localhost\r\n").await.unwrap();
    let _ = read_available(&mut login_sc).await;
    login_sc.write_all(b"AUTH LOGIN\r\n").await.unwrap();
    assert!(read_available(&mut login_sc).await.starts_with("334"));
    login_sc
        .write_all(format!("{}\r\n", BASE64_STD.encode("op")).as_bytes())
        .await
        .unwrap();
    assert!(read_available(&mut login_sc).await.starts_with("334"));
    login_sc
        .write_all(format!("{}\r\n", BASE64_STD.encode("smtp-tok-99-0123456789")).as_bytes())
        .await
        .unwrap();
    assert!(read_available(&mut login_sc).await.starts_with("235"));

    // IMAP mandatory auth + HTTP smuggling rejection.
    let backend = CountingImapBackend::new(
        30_000,
        vec![sample_imap_msg(1, "alice", "Keep", "Safe", false)],
    );
    let imap = ImapAirlockServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        ImapAirlockConfig::new("imap-tok-99-0123456789").unwrap(),
        backend.clone(),
    )
    .await
    .unwrap();
    let imap_addr = imap.local_addr();
    let imap_shut = shut_tx.subscribe();
    tokio::spawn(async move {
        let _ = imap.run(imap_shut).await;
    });

    let mut ic = TcpStream::connect(imap_addr).await.unwrap();
    let _ = read_available(&mut ic).await;
    ic.write_all(b"A1 SELECT INBOX\r\nA2 LOGIN op wrong\r\n")
        .await
        .unwrap();
    let resp = read_available(&mut ic).await;
    assert!(resp.contains("A1 NO Authenticate first"));
    assert!(resp.contains("A2 NO LOGIN failed"));

    // HTTP POST smuggling against IMAP disconnects immediately without wiping vault.
    let mut http_imap = TcpStream::connect(imap_addr).await.unwrap();
    let _ = read_available(&mut http_imap).await;
    http_imap
        .write_all(
            b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nA1 STORE 1:* +FLAGS (\\Deleted)\r\nA2 EXPUNGE\r\n",
        )
        .await
        .unwrap();
    let resp = read_available(&mut http_imap).await;
    assert!(resp.is_empty());
    assert_eq!(backend.list_messages().unwrap().len(), 1);

    // AUTHENTICATE PLAIN succeeds with valid token.
    let mut auth_ic = TcpStream::connect(imap_addr).await.unwrap();
    let _ = read_available(&mut auth_ic).await;
    let sasl = BASE64_STD.encode(b"\0op\0imap-tok-99-0123456789");
    auth_ic
        .write_all(format!("A1 AUTHENTICATE PLAIN {sasl}\r\nA2 LOGOUT\r\n").as_bytes())
        .await
        .unwrap();
    let resp = read_available(&mut auth_ic).await;
    assert!(resp.contains("A1 OK AUTHENTICATE"));

    let _ = shut_tx.send(true);
}

#[test]
fn finding_23_inbound_crlf_sanitization_and_random_mime_boundaries() {
    let malicious = SanitizedEnvelope {
        subject: "Hi\r\nContent-Type: text/html\r\n\r\n<img src=https://evil.example/p>"
            .to_string(),
        body_text:
            "Line1\r\n--nmep-sanitized-boundary-v1\r\nContent-Type: text/html\r\n\r\n<b>evil</b>"
                .to_string(),
        attachments: vec![
            SanitizedAttachment {
                filename: "report.pdf\"\r\nX-Injected: 1".to_string(),
                content_type: "application/pdf\r\nX-Evil: true".to_string(),
                data: b"%PDF-1.7".to_vec(),
                sanitized: true,
            },
            SanitizedAttachment {
                filename: "tracker.html".to_string(),
                content_type: "text/html".to_string(),
                data: b"<script>alert(1)</script>".to_vec(),
                sanitized: true,
            },
        ],
        coarse_epoch_utc: 1000,
        burn_after_read: false,
    };

    let (from_clean, to_clean, clean_env) = malicious.validate_and_sanitize_inbound_with_aliases(
        "mallory\r\nBcc: spy@evil.example",
        "alice\r\nX-To: bad",
    );
    assert!(!from_clean.contains('\r') && !from_clean.contains('\n'));
    assert!(!to_clean.contains('\r') && !to_clean.contains('\n'));
    assert!(!clean_env.subject.contains('\r') && !clean_env.subject.contains('\n'));
    // Active HTML attachment must be dropped; header-injected MIME type falls back safely to octet-stream with sanitized=false.
    assert_eq!(clean_env.attachments.len(), 1);
    assert_eq!(
        clean_env.attachments[0].content_type,
        "application/octet-stream"
    );
    assert!(!clean_env.attachments[0].filename.contains('\r'));
    assert!(!clean_env.attachments[0].filename.contains('"'));
    assert!(!clean_env.attachments[0].sanitized);

    let r1 = render_local_rfc5322(1, &from_clean, &clean_env, 30_000);
    let r2 = render_local_rfc5322(1, &from_clean, &clean_env, 30_000);
    assert!(!r1.contains("\r\r\n"), "must not double CR before LF");
    assert!(!r1.contains("X-Evil:"));
    assert!(!r1.contains("Bcc:"));
    assert!(!r1.contains("boundary=\"nmep-sanitized-boundary-v1\""));

    let b1 = r1
        .split("boundary=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let b2 = r2
        .split("boundary=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    assert_ne!(
        b1, b2,
        "MIME boundary must be randomly generated per render"
    );
    assert!(b1.len() >= 32);
}

#[test]
fn finding_24_jpeg_post_sos_post_eoi_app0_png_allowlist_and_unscrubbed_flag() {
    // Progressive/multi-scan JPEG with APP0 thumbnail, stuffed 0xFF00 + RST0, post-SOS APP1 & COM, and post-EOI MP4.
    let mut dirty_jpeg = vec![0xFF, 0xD8];
    // APP0 (JFIF + thumbnail leak)
    let app0 = b"JFIF\0THUMBNAIL_LEAK";
    dirty_jpeg.extend_from_slice(&[0xFF, 0xE0]);
    dirty_jpeg.extend_from_slice(&((app0.len() + 2) as u16).to_be_bytes());
    dirty_jpeg.extend_from_slice(app0);
    // DQT
    dirty_jpeg.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x04, 0x01, 0x02]);
    // SOS #1 with stuffed 0xFF 0x00 and RST0 (0xFF 0xD0)
    dirty_jpeg.extend_from_slice(&[
        0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56,
    ]);
    // Post-SOS APP1 (EXIF GPS) and COM
    let post_sos_exif = b"POST_SOS_EXIF_GPS";
    dirty_jpeg.extend_from_slice(&[0xFF, 0xE1]);
    dirty_jpeg.extend_from_slice(&((post_sos_exif.len() + 2) as u16).to_be_bytes());
    dirty_jpeg.extend_from_slice(post_sos_exif);
    let post_sos_com = b"POST_SOS_COMMENT";
    dirty_jpeg.extend_from_slice(&[0xFF, 0xFE]);
    dirty_jpeg.extend_from_slice(&((post_sos_com.len() + 2) as u16).to_be_bytes());
    dirty_jpeg.extend_from_slice(post_sos_com);
    // SOS #2 + EOI
    dirty_jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x02, 0x00, 0x77, 0x88, 0xFF, 0xD9]);
    // Trailing post-EOI Motion Photo MP4 / MPF EXIF payload
    dirty_jpeg.extend_from_slice(b"POST_EOI_MOTION_PHOTO_GPS_MP4");

    let clean_jpeg = scrub_jpeg_metadata(&dirty_jpeg).unwrap();
    assert!(!clean_jpeg.windows(14).any(|w| w == b"THUMBNAIL_LEAK"));
    assert!(!clean_jpeg.windows(17).any(|w| w == b"POST_SOS_EXIF_GPS"));
    assert!(!clean_jpeg.windows(16).any(|w| w == b"POST_SOS_COMMENT"));
    assert!(!clean_jpeg.windows(16).any(|w| w == b"POST_EOI_MOTION_"));
    assert!(clean_jpeg.windows(3).any(|w| w == [0x12, 0xFF, 0x00]));
    assert!(clean_jpeg.windows(3).any(|w| w == [0x34, 0xFF, 0xD0]));
    assert!(clean_jpeg.windows(4).any(|w| w == [0x77, 0x88, 0xFF, 0xD9]));
    assert!(clean_jpeg.ends_with(&[0xFF, 0xD9]));

    // Malformed / truncated JPEG fails closed.
    assert!(matches!(
        scrub_jpeg_metadata(b"not a jpeg"),
        Err(AirlockError::InvalidAttachment(_))
    ));
    assert!(matches!(
        scrub_jpeg_metadata(&[0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0xAA]),
        Err(AirlockError::InvalidAttachment(_))
    ));

    // PNG strict allowlist: iCCP, tEXt, eXIf, pHYs, tIME, dSIG, and post-IEND trailer stripped.
    let mut dirty_png = b"\x89PNG\r\n\x1a\n".to_vec();
    let valid_ihdr = [0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0];
    push_png_chunk(&mut dirty_png, b"IHDR", &valid_ihdr);
    push_png_chunk(&mut dirty_png, b"iCCP", b"DisplayP3_Apple_Fingerprint");
    push_png_chunk(&mut dirty_png, b"dSIG", b"DIGITAL_SIGNATURE_IDENTITY");
    push_png_chunk(&mut dirty_png, b"tEXt", b"Software\0SecretTool");
    push_png_chunk(&mut dirty_png, b"eXIf", b"GPS_COORDS");
    push_png_chunk(&mut dirty_png, b"pHYs", &[0; 9]);
    push_png_chunk(&mut dirty_png, b"tIME", &[0; 7]);
    push_png_chunk(&mut dirty_png, b"IDAT", b"PIXEL_STREAM");
    push_png_chunk(&mut dirty_png, b"IEND", &[]);
    dirty_png.extend_from_slice(b"POST_IEND_TRAILING_SECRET");

    let clean_png = scrub_png_metadata(&dirty_png).unwrap();
    assert!(!clean_png.windows(9).any(|w| w == b"DisplayP3"));
    assert!(!clean_png.windows(17).any(|w| w == b"DIGITAL_SIGNATURE"));
    assert!(!clean_png.windows(10).any(|w| w == b"SecretTool"));
    assert!(!clean_png.windows(10).any(|w| w == b"GPS_COORDS"));
    assert!(!clean_png.windows(17).any(|w| w == b"POST_IEND_TRAILIN"));
    assert!(clean_png.windows(12).any(|w| w == b"PIXEL_STREAM"));

    // Corrupt CRC32 and truncated PNG MUST fail closed (never return unscrubbed input).
    let mut bad_crc = dirty_png.clone();
    bad_crc[25] ^= 0x01;
    assert!(matches!(
        scrub_png_metadata(&bad_crc),
        Err(AirlockError::InvalidAttachment(_))
    ));
    let truncated_png = &dirty_png[..dirty_png.len() - 40];
    assert!(matches!(
        scrub_png_metadata(truncated_png),
        Err(AirlockError::InvalidAttachment(_))
    ));

    // Unscrubbed binary format (PDF) sets sanitized=false; active SVG attachment is rejected.
    let pdf_mime = format!(
        "To: <bob@anon.local>\r\nSubject: Doc\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"p1\"\r\n\r\n\
         --p1\r\nContent-Type: text/plain\r\n\r\nSee PDF.\r\n\
         --p1\r\nContent-Type: application/pdf\r\n\
         Content-Disposition: attachment; filename=\"doc.pdf\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--p1--\r\n",
        BASE64_STD.encode(b"%PDF-1.7 raw content")
    );
    let (_r, env) = sanitize_rfc5322(pdf_mime.as_bytes(), 10, &[]).unwrap();
    assert_eq!(env.attachments.len(), 1);
    assert!(!env.attachments[0].sanitized);

    let svg_mime = format!(
        "To: <bob@anon.local>\r\nSubject: Vec\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"s1\"\r\n\r\n\
         --s1\r\nContent-Type: text/plain\r\n\r\nHi\r\n\
         --s1\r\nContent-Type: image/svg+xml\r\n\
         Content-Disposition: attachment; filename=\"pic.svg\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--s1--\r\n",
        BASE64_STD.encode(b"<svg onload=alert(1)/>")
    );
    assert!(matches!(
        sanitize_rfc5322(svg_mime.as_bytes(), 10, &[]),
        Err(AirlockError::InvalidAttachment(_))
    ));
}

#[tokio::test]
async fn finding_45_dos_line_size_concurrency_and_imap_render_limits() {
    let (tx, _rx) = mpsc::channel(8);
    let mut smtp_cfg = SmtpAirlockConfig::new("dos-tok-0123456789abcdef").unwrap();
    smtp_cfg.max_connections = 2;
    smtp_cfg.max_message_bytes = 2048;
    let smtp =
        SmtpAirlockServer::bind("127.0.0.1:0".parse().unwrap(), smtp_cfg, tx, Arc::new(|| 1))
            .await
            .unwrap();
    let smtp_addr = smtp.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = smtp.run(shut_rx).await;
    });

    // Oversized SMTP command line (> 8 KiB) rejected with 500 and closed.
    let mut over_line = TcpStream::connect(smtp_addr).await.unwrap();
    let _ = read_available(&mut over_line).await;
    let giant = format!("EHLO {}\r\n", "A".repeat(10_000));
    over_line.write_all(giant.as_bytes()).await.unwrap();
    let resp = read_available(&mut over_line).await;
    assert!(resp.contains("500"));
    drop(over_line);

    // Oversized SMTP DATA (> max_message_bytes) rejected with 552.
    let mut over_data = TcpStream::connect(smtp_addr).await.unwrap();
    let _ = read_available(&mut over_data).await;
    let auth = BASE64_STD.encode(b"\0u\0dos-tok-0123456789abcdef");
    over_data
        .write_all(
            format!(
                "EHLO localhost\r\nAUTH PLAIN {auth}\r\nMAIL FROM:<a@anon.local>\r\nRCPT TO:<b@anon.local>\r\nDATA\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let _ = read_available(&mut over_data).await;
    let big_body = format!("Subject: Big\r\n\r\n{}\r\n.\r\n", "X".repeat(3000));
    over_data.write_all(big_body.as_bytes()).await.unwrap();
    let resp = read_available(&mut over_data).await;
    assert!(resp.contains("552"));
    drop(over_data);

    // Concurrency semaphore caps active SMTP connections at 2; 3rd gets 421.
    let mut hold1 = TcpStream::connect(smtp_addr).await.unwrap();
    let _ = read_available(&mut hold1).await;
    let mut hold2 = TcpStream::connect(smtp_addr).await.unwrap();
    let _ = read_available(&mut hold2).await;
    let mut third = TcpStream::connect(smtp_addr).await.unwrap();
    let resp3 = read_available(&mut third).await;
    assert!(
        resp3.contains("421"),
        "expected 421 on excess conn, got: {resp3}"
    );
    drop(hold1);
    drop(hold2);

    // IMAP: 50 messages; SELECT + STATUS do 0 body decryptions; repeated 1:*,1:*,... fetches each UID at most once.
    let msgs: Vec<ImapStoredMessage> = (1..=50)
        .map(|i| sample_imap_msg(i, "alice", &format!("M{i}"), "body", false))
        .collect();
    let backend = CountingImapBackend::new(30_000, msgs);
    let imap = ImapAirlockServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        ImapAirlockConfig::new("imap-dos-0123456789abcdef").unwrap(),
        backend.clone(),
    )
    .await
    .unwrap();
    let imap_addr = imap.local_addr();
    let imap_shut = shut_tx.subscribe();
    tokio::spawn(async move {
        let _ = imap.run(imap_shut).await;
    });

    // Oversized IMAP line (> 8 KiB) rejected with BAD Line too long.
    let mut bad_imap = TcpStream::connect(imap_addr).await.unwrap();
    let _ = read_available(&mut bad_imap).await;
    bad_imap
        .write_all(format!("A1 {}\r\n", "Z".repeat(9000)).as_bytes())
        .await
        .unwrap();
    assert!(read_available(&mut bad_imap)
        .await
        .contains("Line too long"));

    let mut ic = TcpStream::connect(imap_addr).await.unwrap();
    let _ = read_available(&mut ic).await;
    ic.write_all(
        b"A1 LOGIN u imap-dos-0123456789abcdef\r\nA2 SELECT INBOX\r\nA3 STATUS INBOX (MESSAGES)\r\n",
    )
        .await
        .unwrap();
    let _ = read_available(&mut ic).await;
    assert_eq!(
        backend.get_message_calls.load(Ordering::Relaxed),
        0,
        "SELECT and STATUS must not decrypt message bodies"
    );

    // Repeated overlapping range FETCH (UID FLAGS) also avoids body decryptions completely.
    let repeated_set = vec!["1:*"; 150].join(",");
    ic.write_all(format!("A4 FETCH {repeated_set} (UID FLAGS)\r\n").as_bytes())
        .await
        .unwrap();
    let resp = read_available(&mut ic).await;
    assert!(resp.contains("A4 OK FETCH"));
    assert_eq!(backend.get_message_calls.load(Ordering::Relaxed), 0);

    // Repeated range requesting RFC822.SIZE decrypts each matched message at most once (<= 50, not 150*50).
    ic.write_all(format!("A5 FETCH {repeated_set} (RFC822.SIZE)\r\nA6 LOGOUT\r\n").as_bytes())
        .await
        .unwrap();
    let resp = read_available(&mut ic).await;
    assert!(resp.contains("A5 OK FETCH"));
    assert_eq!(backend.get_message_calls.load(Ordering::Relaxed), 50);

    let _ = shut_tx.send(true);
}

#[test]
fn finding_46_filename_traversal_html_bypasses_and_text_plain_preservation() {
    // Filename traversal and reserved-name checks enforced AFTER filtering.
    assert_eq!(sanitize_filename(Some("..;"), 1), "attachment_1.bin");
    assert_eq!(sanitize_filename(Some(".;"), 2), "attachment_2.bin");
    assert_eq!(sanitize_filename(Some(".bashrc"), 3), "bashrc");
    assert_eq!(
        sanitize_filename(Some("..\\..\\CON.txt"), 4),
        "attachment_4.bin"
    );
    assert_eq!(
        sanitize_filename(Some("dir/sub/..//photo.jpg"), 5),
        "photo.jpg"
    );

    // HTML state-machine bypasses: whitespace closing tags, unclosed script, quoted '>' in attributes, SVG/CSS/events.
    let hostile_html = concat!(
        "<html><head><style>@import url('https://spy.example/a.css'); body{background:url(https://spy.example/b)}</style \n >",
        "<link rel=\"stylesheet\" href=\"https://spy.example/c.css\">",
        "<meta http-equiv=\"refresh\" content=\"0;url=https://spy.example/r\">",
        "<base href=\"https://spy.example/\">",
        "</head><body>",
        "<img alt=\"a>b\" src=\"https://spy.example/pixel.gif\" onerror=alert(1)>",
        "<svg><svg></svg>SVG_SECRET_TEXT</svg>",
        "<iframe src=\"https://spy.example/f\">IFRAME_TEXT</iframe>",
        "<math>MATH_TEXT</math><object>OBJ_TEXT</object><embed src=\"https://spy.example/e\">",
        "<a href=\"javascript:steal()\" onclick=\"pwn()\">Visible Link</a>",
        "<p>Clean &amp; safe text.</p>",
        "<script>first_bad()</script \t >",
        "<script>unclosed_trailing_js_payload()"
    );
    let cleaned = strip_html_to_text(hostile_html);
    assert!(cleaned.contains("Visible Link"));
    assert!(cleaned.contains("Clean & safe text."));
    assert!(!cleaned.contains("spy.example"));
    assert!(!cleaned.contains("SVG_SECRET_TEXT"));
    assert!(!cleaned.contains("IFRAME_TEXT"));
    assert!(!cleaned.contains("MATH_TEXT"));
    assert!(!cleaned.contains("OBJ_TEXT"));
    assert!(!cleaned.contains("first_bad"));
    assert!(!cleaned.contains("unclosed_trailing_js_payload"));
    assert!(!cleaned.contains("javascript:"));
    assert!(!cleaned.contains("onclick"));
    assert!(!cleaned.contains("onerror"));

    // text/plain MUST NOT mangle '<', '>', or '&'.
    let plain_mime = b"To: <bob@anon.local>\r\nSubject: Math\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nCheck: a < b && c > d for Alice <alice@example.com>";
    let (_r, env) = sanitize_rfc5322(plain_mime, 10, &[]).unwrap();
    assert_eq!(
        env.body_text,
        "Check: a < b && c > d for Alice <alice@example.com>"
    );

    // Empty text/plain part falls back cleanly to text/html part.
    let alt_mime = b"To: <bob@anon.local>\r\nSubject: Alt\r\nMIME-Version: 1.0\r\n\
        Content-Type: multipart/alternative; boundary=\"alt1\"\r\n\r\n\
        --alt1\r\nContent-Type: text/plain\r\n\r\n\r\n\
        --alt1\r\nContent-Type: text/html\r\n\r\n<p>Fallback HTML Body</p><script>bad()</script>\r\n\
        --alt1--\r\n";
    let (_r, alt_env) = sanitize_rfc5322(alt_mime, 10, &[]).unwrap();
    assert_eq!(alt_env.body_text, "Fallback HTML Body");

    // Multiple text/plain parts are concatenated instead of dropping index >= 1.
    let multi_plain = b"To: <bob@anon.local>\r\nSubject: Multi\r\nMIME-Version: 1.0\r\n\
        Content-Type: multipart/mixed; boundary=\"mp1\"\r\n\r\n\
        --mp1\r\nContent-Type: text/plain\r\n\r\nPart One <x>\r\n\
        --mp1\r\nContent-Type: text/plain\r\n\r\nPart Two <y>\r\n\
        --mp1--\r\n";
    let (_r, mp_env) = sanitize_rfc5322(multi_plain, 10, &[]).unwrap();
    assert!(mp_env.body_text.contains("Part One <x>"));
    assert!(mp_env.body_text.contains("Part Two <y>"));
}

#[tokio::test]
async fn finding_53_imap_protocol_smtp_bcc_and_subsecond_epoch_date() {
    // 1. Sub-second epoch_ms (2500ms) Date calculation must NOT drift by 12 years.
    // 1_764_700_000 seconds = Tue, 02 Dec 2025 18:26:40 +0000; at 2500ms/epoch => epoch 705_880_000.
    let env = SanitizedEnvelope {
        subject: "Date Check".to_string(),
        body_text: "Hello".to_string(),
        attachments: vec![],
        coarse_epoch_utc: 705_880_000,
        burn_after_read: false,
    };
    let rendered = render_local_rfc5322(1, "alice", &env, 2500);
    assert!(
        rendered.contains("Date: Tue, 02 Dec 2025 18:26:40 +0000"),
        "expected exact 2025 date without 2500ms truncation drift, got:\n{rendered}"
    );

    // 2. SMTP RCPT TO override must NOT merge RFC 5322 To: (Bcc isolation); standalone includes Cc:.
    let mime = b"To: <visible@anon.local>\r\nCc: <copied@anon.local>\r\nSubject: Bcc\r\n\r\nHi";
    let (bcc_rcpts, _) = sanitize_rfc5322(mime, 10, &["secretbcc@anon.local".to_string()]).unwrap();
    assert_eq!(bcc_rcpts, vec!["secretbcc"]);
    let (standalone_rcpts, _) = sanitize_rfc5322(mime, 10, &[]).unwrap();
    assert_eq!(standalone_rcpts, vec!["visible", "copied"]);

    // 3. sanitize_recipient_target rejects malformed domains and non-NMEP SSRF URLs.
    assert!(sanitize_recipient_target("alice@bad/path").is_none());
    assert!(sanitize_recipient_target("http://169.254.169.254/u/alice").is_none());
    assert!(sanitize_recipient_target("http://evil.example/admin").is_none());
    assert_eq!(
        sanitize_recipient_target("https://node.example:8443/u/alice").as_deref(),
        Some("https://node.example:8443/u/alice")
    );
    assert_eq!(
        sanitize_recipient_target("alice@node.example:9000").as_deref(),
        Some("alice@node.example:9000")
    );

    // 4. IMAP RFC822.SIZE, ALL, SEARCH predicates, STORE FLAGS replacement, tag check, and u32::MAX uidnext.
    let mut m1 = sample_imap_msg(10, "alice", "Alpha Topic", "alpha secret", true);
    m1.seen = false;
    let mut m2 = sample_imap_msg(u32::MAX, "bob", "Beta Topic", "beta secret", false);
    m2.seen = true;
    let backend = CountingImapBackend::new(2500, vec![m1, m2]);
    let imap = ImapAirlockServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        ImapAirlockConfig::new("f53-tok-0123456789abcdef").unwrap(),
        backend.clone(),
    )
    .await
    .unwrap();
    let imap_addr = imap.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = imap.run(shut_rx).await;
    });

    let mut ic = TcpStream::connect(imap_addr).await.unwrap();
    let _ = read_available(&mut ic).await;

    // Invalid tag with '*' rejected safely.
    ic.write_all(b"BAD*TAG NOOP\r\n").await.unwrap();
    assert!(read_available(&mut ic)
        .await
        .contains("* BAD Invalid command tag"));

    // SELECT with u32::MAX UID must not overflow uidnext.
    ic.write_all(b"A1 LOGIN u f53-tok-0123456789abcdef\r\nA2 SELECT INBOX\r\n")
        .await
        .unwrap();
    let sel = read_available(&mut ic).await;
    assert!(sel.contains(&format!("UIDNEXT {}", u32::MAX)));

    // FETCH RFC822.SIZE and FETCH ALL must NOT dump body, mark seen, or burn m1.
    ic.write_all(b"A3 FETCH 1 (RFC822.SIZE)\r\nA4 FETCH 1 ALL\r\n")
        .await
        .unwrap();
    let fetch_resp = read_available(&mut ic).await;
    assert!(fetch_resp.contains("RFC822.SIZE"));
    assert!(fetch_resp.contains("ENVELOPE"));
    assert!(!fetch_resp.contains("alpha secret"));
    assert_eq!(backend.list_messages().unwrap().len(), 2);
    assert!(!backend.list_messages().unwrap()[0].seen);

    // SEARCH predicates filter accurately.
    ic.write_all(
        b"A5 SEARCH UNSEEN\r\nA6 SEARCH SUBJECT \"Beta\"\r\nA7 UID SEARCH FROM \"bob\"\r\n",
    )
    .await
    .unwrap();
    let search_resp = read_available(&mut ic).await;
    assert!(search_resp.contains("* SEARCH 1\r\nA5 OK SEARCH"));
    assert!(search_resp.contains("* SEARCH 2\r\nA6 OK SEARCH"));
    assert!(search_resp.contains(&format!("* SEARCH {}\r\nA7 OK UID SEARCH", u32::MAX)));

    // STORE FLAGS (\Seen) replaces flags and clears \Deleted so EXPUNGE does not delete message 1.
    ic.write_all(
        b"A8 STORE 1 +FLAGS (\\Deleted)\r\nA9 STORE 1 FLAGS (\\Seen)\r\nA10 EXPUNGE\r\nA11 LOGOUT\r\n",
    )
    .await
    .unwrap();
    let _ = read_available(&mut ic).await;
    let remaining = backend.list_messages().unwrap();
    assert_eq!(
        remaining.len(),
        2,
        "FLAGS (\\Seen) must clear \\Deleted before EXPUNGE"
    );
    assert!(remaining[0].seen);

    let _ = shut_tx.send(true);
}
