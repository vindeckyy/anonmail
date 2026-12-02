use anonmail_airlock::{
    ensure_loopback,
    imap_local::{ImapAirlockServer, ImapMailboxBackend, ImapStoredMessage},
    sanitizer::{sanitize_rfc5322, scrub_jpeg_metadata, scrub_png_metadata, SanitizedEnvelope},
    smtp_local::SmtpAirlockServer,
    AirlockError,
};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, watch},
};

#[test]
fn sanitizer_strips_trace_headers_tracking_html_and_image_metadata() {
    // Synthetic JPEG with SOI + APP1(EXIF GPS) + DQT + SOS scan + EOI.
    let mut dirty_jpeg = vec![0xFF, 0xD8];
    dirty_jpeg.extend_from_slice(&[0xFF, 0xE1, 0x00, 0x0C]);
    dirty_jpeg.extend_from_slice(b"ExifGPSLOC");
    dirty_jpeg.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x07]);
    dirty_jpeg.extend_from_slice(b"Track");
    dirty_jpeg.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x04, 0x01, 0x02]);
    dirty_jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0xAA, 0xBB, 0xFF, 0xD9]);

    let clean_jpeg = scrub_jpeg_metadata(&dirty_jpeg);
    assert!(!clean_jpeg.windows(4).any(|w| w == b"Exif"));
    assert!(!clean_jpeg.windows(5).any(|w| w == b"Track"));
    assert!(clean_jpeg.starts_with(&[0xFF, 0xD8]));
    assert!(clean_jpeg.ends_with(&[0xFF, 0xD9]));

    // Synthetic PNG with IHDR + tEXt + eXIf + IDAT + IEND.
    let mut dirty_png = b"\x89PNG\r\n\x1a\n".to_vec();
    let push_chunk = |dst: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]| {
        dst.extend_from_slice(&(data.len() as u32).to_be_bytes());
        dst.extend_from_slice(tag);
        dst.extend_from_slice(data);
        dst.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    };
    push_chunk(&mut dirty_png, b"IHDR", &[0; 13]);
    push_chunk(&mut dirty_png, b"tEXt", b"Author\0RealOperatorName");
    push_chunk(&mut dirty_png, b"eXIf", b"GPS_LAT_LONG_SECRET");
    push_chunk(&mut dirty_png, b"IDAT", b"PIXELS");
    push_chunk(&mut dirty_png, b"IEND", &[]);

    let clean_png = scrub_png_metadata(&dirty_png);
    assert!(!clean_png.windows(16).any(|w| w == b"RealOperatorName"));
    assert!(!clean_png.windows(12).any(|w| w == b"GPS_LAT_LONG"));
    assert!(clean_png.windows(4).any(|w| w == b"IHDR"));
    assert!(clean_png.windows(4).any(|w| w == b"IDAT"));
    assert!(clean_png.windows(4).any(|w| w == b"IEND"));

    // Build MIME message with trace headers, timezone leak, HTML tracker, and dirty JPEG.
    let raw_mime = format!(
        "Received: from [192.168.1.44] (ip-leak.isp.example [203.0.113.99]) by mx.example\r\n\
         User-Agent: Thunderbird/128.0 LeakClient\r\n\
         X-Mailer: Apple Mail (999)\r\n\
         Message-ID: <secret-host-uuid@macbook.local>\r\n\
         Date: Wed, 02 Dec 2026 14:42:00 -0700\r\n\
         From: <sender@isp.example>\r\n\
         To: <Bob@anon.local>\r\n\
         X-AnonMail-Burn: true\r\n\
         Subject: Sanitized check\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"b1\"\r\n\
         \r\n\
         --b1\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         \r\n\
         <html><body><p>Meet at pier 9.</p><img src=\"https://spy.example/open.gif\"/><script>steal()</script></body></html>\r\n\
         --b1\r\n\
         Content-Type: image/jpeg\r\n\
         Content-Disposition: attachment; filename=\"../../etc/photo.jpg\"\r\n\
         Content-Transfer-Encoding: base64\r\n\
         \r\n\
         {}\r\n\
         --b1--\r\n",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &dirty_jpeg)
    );

    let (rcpts, env) = sanitize_rfc5322(raw_mime.as_bytes(), 500, &[]).unwrap();
    assert_eq!(rcpts, vec!["bob"]);
    assert!(env.burn_after_read);
    assert_eq!(env.coarse_epoch_utc, 500);
    assert!(env.body_text.contains("Meet at pier 9."));
    assert!(!env.body_text.contains("spy.example"));
    assert!(!env.body_text.contains("steal()"));
    assert_eq!(env.attachments.len(), 1);
    assert_eq!(env.attachments[0].filename, "photo.jpg");
    assert!(!env.attachments[0].data.windows(4).any(|w| w == b"Exif"));
}

#[test]
fn rejects_non_loopback_bind_addresses() {
    let public_addr: SocketAddr = "0.0.0.0:2525".parse().unwrap();
    assert!(matches!(
        ensure_loopback(public_addr),
        Err(AirlockError::NonLoopbackBind(_))
    ));
}

struct MemImapBackend {
    msgs: Mutex<Vec<ImapStoredMessage>>,
}

impl ImapMailboxBackend for MemImapBackend {
    fn epoch_duration_secs(&self) -> u64 {
        30
    }

    fn list_messages(&self) -> Result<Vec<ImapStoredMessage>, String> {
        Ok(self.msgs.lock().unwrap().clone())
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

    fn burn_uids(&self, uids: &[u32]) -> Result<usize, String> {
        let mut g = self.msgs.lock().unwrap();
        let before = g.len();
        g.retain(|m| !uids.contains(&m.uid));
        Ok(before - g.len())
    }
}

#[tokio::test]
async fn live_loopback_smtp_and_imap_roundtrip() {
    let (tx, mut rx) = mpsc::channel(8);
    let smtp = SmtpAirlockServer::bind("127.0.0.1:0".parse().unwrap(), tx, Arc::new(|| 77))
        .await
        .unwrap();
    let smtp_addr = smtp.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = smtp.run(shut_rx).await;
    });

    let mut client = TcpStream::connect(smtp_addr).await.unwrap();
    let mut buf = [0u8; 2048];
    let _ = client.read(&mut buf).await.unwrap();
    client.write_all(b"EHLO localhost\r\n").await.unwrap();
    let _ = client.read(&mut buf).await.unwrap();
    client
        .write_all(b"MAIL FROM:<me@anon.local>\r\n")
        .await
        .unwrap();
    let _ = client.read(&mut buf).await.unwrap();
    client
        .write_all(b"RCPT TO:<alice@anon.local>\r\n")
        .await
        .unwrap();
    let _ = client.read(&mut buf).await.unwrap();
    client.write_all(b"DATA\r\n").await.unwrap();
    let _ = client.read(&mut buf).await.unwrap();
    client
        .write_all(
            b"Subject: Airlock TCP Test\r\nX-Mailer: SpyClient\r\n\r\nHello via loopback SMTP.\r\n.\r\n",
        )
        .await
        .unwrap();
    let n = client.read(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf[..n]);
    assert!(
        resp.starts_with("250"),
        "unexpected SMTP DATA reply: {resp}"
    );
    client.write_all(b"QUIT\r\n").await.unwrap();

    let queued = rx.recv().await.unwrap();
    assert_eq!(queued.recipients, vec!["alice"]);
    assert_eq!(queued.envelope.subject, "Airlock TCP Test");
    assert_eq!(queued.envelope.body_text, "Hello via loopback SMTP.");

    // Feed sanitized envelope into IMAP backend and verify FETCH + EXPUNGE burn.
    let backend = Arc::new(MemImapBackend {
        msgs: Mutex::new(vec![ImapStoredMessage {
            uid: 101,
            petname: "alice".to_string(),
            envelope: SanitizedEnvelope {
                subject: queued.envelope.subject,
                body_text: queued.envelope.body_text,
                attachments: queued.envelope.attachments,
                coarse_epoch_utc: 77,
                burn_after_read: false,
            },
            seen: false,
        }]),
    });

    let imap = ImapAirlockServer::bind("127.0.0.1:0".parse().unwrap(), backend.clone())
        .await
        .unwrap();
    let imap_addr = imap.local_addr();
    let imap_shut = shut_tx.subscribe();
    tokio::spawn(async move {
        let _ = imap.run(imap_shut).await;
    });

    let mut ic = TcpStream::connect(imap_addr).await.unwrap();
    let _ = ic.read(&mut buf).await.unwrap();
    ic.write_all(b"A1 LOGIN op tok\r\nA2 SELECT INBOX\r\nA3 FETCH 1 (BODY[])\r\n")
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let n = ic.read(&mut buf).await.unwrap();
    let imap_out = String::from_utf8_lossy(&buf[..n]);
    assert!(imap_out.contains("Airlock TCP Test"));
    assert!(imap_out.contains("Hello via loopback SMTP."));
    assert!(!imap_out.contains("SpyClient"));

    ic.write_all(b"A4 STORE 1 +FLAGS (\\Deleted)\r\nA5 EXPUNGE\r\nA6 LOGOUT\r\n")
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(backend.list_messages().unwrap().is_empty());

    let _ = shut_tx.send(true);
}
