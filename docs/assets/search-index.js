window.ANONMAIL_SEARCH_INDEX = [
  {
    page: "Start Here",
    href: "index.html#start-here",
    title: "Start Here: Metadata-Private Email Without Server Mailboxes",
    snippet: "Plain-English overview of AnonMail and NMEP/1, prebuilt v0.3.0 installers, and how constant-rate epochs eliminate server mail queues.",
    keywords: "start overview nmep1 installers download release desktop clearnet"
  },
  {
    page: "Start Here",
    href: "index.html#plain-english-overview",
    title: "What Regular Encrypted Email Leaks vs AnonMail",
    snippet: "Why SMTP, IMAP, OpenPGP, and hosted webmail still expose account directories, MX records, delivery timing, and non-repudiable signatures.",
    keywords: "metadata smtp imap openpgp pgp smime proton tuta webmail comparison"
  },
  {
    page: "Start Here",
    href: "index.html#choose-workflow",
    title: "Choose Your Workflow",
    snippet: "Pick between the native desktop app, self-hosted Clearnet Email URLs, terminal and Thunderbird/Neomutt/aerc airlock, or remote quorum relays.",
    keywords: "workflow desktop clearnet cli tui thunderbird neomutt aerc quorum"
  },
  {
    page: "Start Here",
    href: "index.html#protocol-simulator",
    title: "Interactive 4-Step NMEP/1 Protocol Simulator",
    snippet: "Step through VDPF blind writes, 60% epoch verify_cs sealing, 2-server XOR-PIR reads, idle chaff parity, and offline authorship forgery.",
    keywords: "simulator interactive vdpf chaff verify_cs pir xor deniability forge"
  },
  {
    page: "Start Here",
    href: "index.html#when-to-use-another-tool",
    title: "When to Use a Different Tool",
    snippet: "Candid boundaries covering Gmail/Outlook port-25 MX federation, real-time chat tools like Signal or SimpleX, and v0.3.0 audit status.",
    keywords: "limits gmail outlook mx signal simplex audit warning tradeoffs"
  },
  {
    page: "Core Concepts",
    href: "concepts.html#epochs-and-chaff",
    title: "Fixed Epochs and Constant-Rate Chaff",
    snippet: "How 30-second ticks, constant PIR batches (B=2), and zero-vector chaff pad active and idle links into identical 4608-byte frames at 2.75 KB/s.",
    keywords: "epoch chaff constant rate timing traffic analysis 4608 30s 2.75"
  },
  {
    page: "Core Concepts",
    href: "concepts.html#vdpf-and-mlock",
    title: "VDPF Blind Writes and Page-Locked Volatile RAM (mlock)",
    snippet: "Two escrow clerks split a 1024-slot 4 MiB RAM slab locked with libc::mlock, madvise MADV_DONTDUMP, and zeroize on drop.",
    keywords: "vdpf bgi16 blake3 mlock virtuallock madv_dontdump zeroize ram slab"
  },
  {
    page: "Core Concepts",
    href: "concepts.html#verify-cs-anti-poisoning",
    title: "Zero-Leakage Anti-Poisoning (verify_cs)",
    snippet: "How Peer 0 and Peer 1 run a Noise-KK hardened 2-round padded commit-then-reveal seal with salted 512-bit verify_cs proofs at 60% of each epoch under the Riposte model.",
    keywords: "verify_cs 512-bit noise-kk two-round padded riposte byzantine poison seal csprng entropy 60%"
  },
  {
    page: "Core Concepts",
    href: "concepts.html#two-server-xor-pir",
    title: "Information-Theoretic 2-Server XOR-PIR Reads",
    snippet: "Two librarians answer random 4-mask batches (1024 B request, 16896 B response) so neither server learns which slot you read.",
    keywords: "pir xor-pir query mask batch 1024 16896 quantum private read"
  },
  {
    page: "Core Concepts",
    href: "concepts.html#post-quantum-ratchet",
    title: "Hybrid X25519 + ML-KEM-768 Ratchets and Slot Hopping",
    snippet: "Out-of-band nmep1 invites, inner-AEAD 8-slot oblivious intros, 64-level GGM epoch tree, root-key DH + periodic ML-KEM-768 rekeying, and forward secrecy.",
    keywords: "x25519 ml-kem-768 fips 203 ggm post-quantum ratchet invite intro slot hopping rekey"
  },
  {
    page: "Core Concepts",
    href: "concepts.html#authorship-deniability",
    title: "Designated-Verifier Authorship Deniability (dv_mac vs PGP)",
    snippet: "Why NMEP/1 replaces Ed25519/PGP signatures with symmetric keyed BLAKE3 dv_mac tags that recipients can forge locally.",
    keywords: "dv_mac deniability forgery pgp signature non-repudiation blake3"
  },
  {
    page: "Core Concepts",
    href: "concepts.html#vault-and-airlock",
    title: "Dual-Passphrase Deniable Vault, Burn-on-Read, and Airlock",
    snippet: "Headerless 8 MiB + 64 B permuted shared-pool 128 MiB Argon2id vault with equalized dual-open plus opt-in authenticated 127.0.0.1 EXIF and header scrubbing.",
    keywords: "vault argon2id 128 mib permuted pool outer inner decoy burn-on-read exif airlock scrubber"
  },
  {
    page: "Desktop App Manual",
    href: "desktop-guide.html#install-desktop",
    title: "Download and Install on Linux, Windows, and macOS",
    snippet: "Install .deb, .rpm, .AppImage, .msi, -setup.exe, and .dmg releases with SHA256SUMS.txt verification, SmartScreen, WebView2, and Gatekeeper steps.",
    keywords: "install linux deb rpm appimage windows msi setup smartscreen webview2 macos dmg gatekeeper sha256"
  },
  {
    page: "Desktop App Manual",
    href: "desktop-guide.html#build-from-source",
    title: "Build Desktop App From Source and Headless Bridge",
    snippet: "Compile desktop/ React assets and crates/anonmail-desktop with Tauri v2 (strict CSP), or open authenticated --headless-bridge via /#token=<bearer>.",
    keywords: "build source tauri react vite webkitgtk headless-bridge bridge-token-file #token= sessionstorage csp"
  },
  {
    page: "Desktop App Manual",
    href: "desktop-guide.html#vault-onboarding",
    title: "Vault Creation and Partition-Neutral Unlock",
    snippet: "Initialize a fixed-size production 128 MiB Argon2id vault, unlock with equalized timing, and use partition-neutral Unlocked Vault and Lock Vault controls.",
    keywords: "vault onboarding unlocked vault partition neutral passphrase lock"
  },
  {
    page: "Desktop App Manual",
    href: "desktop-guide.html#mail-triage-and-themes",
    title: "Folders, Labels, Density, Search, and Dark/Light Themes",
    snippet: "Navigate Inbox, Drafts, Sent, Starred, Burn-on-read, Archive, Trash, custom labels, Comfortable/Compact density, and Obsidian vs Archival Paper themes.",
    keywords: "inbox folders labels density comfortable compact obsidian archival paper theme"
  },
  {
    page: "Desktop App Manual",
    href: "desktop-guide.html#compose-and-exif",
    title: "Floating Compose and EXIF Attachment Scrubbing",
    snippet: "Draft messages in the bottom-right compose dock, inspect scrubbed JPEG/PNG metadata previews, and queue sends with Cmd/Ctrl+Enter.",
    keywords: "compose draft exif jpeg png attachment scrub preview"
  },
  {
    page: "Desktop App Manual",
    href: "desktop-guide.html#burn-on-read-gate",
    title: "Reading Mail, Click-to-Preview Attachments, and Burn-on-Read Gate",
    snippet: "Inspect sanitized vs unscrubbed attachment badges, click Preview image on PNG/JPEG, force octet-stream downloads, and confirm Decrypt and Shred Vault Blocks.",
    keywords: "burn-on-read shred gate decrypt reader metadata sanitized unscrubbed preview image attachment download"
  },
  {
    page: "Desktop App Manual",
    href: "desktop-guide.html#contacts-and-beacons",
    title: "Contacts, nmep1 Invites, and Clearnet Beacons",
    snippet: "Share rotating Clearnet Email URLs, quarantine unsolicited clearnet introductions, generate one-time nmep1 invites, and verify symmetric fingerprints.",
    keywords: "contacts beacons quarantine intros approve-intro reject-intro nmep1 invite fingerprint clearnet url"
  },
  {
    page: "Desktop App Manual",
    href: "desktop-guide.html#network-and-loopback-drop",
    title: "Epoch Heartbeat, Loopback Test Drop, and Airlock Bindings",
    snippet: "Monitor real/chaff ticks, send a loopback NMEP/1 test drop, and verify 127.0.0.1 SMTP/IMAP status.",
    keywords: "network heartbeat loopback test drop telemetry smtp imap"
  },
  {
    page: "Desktop App Manual",
    href: "desktop-guide.html#deniability-proof-ui",
    title: "Run Authorship Deniability Proof in Settings",
    snippet: "Verify locally inside Settings and Security that recipient-forged PURBs pass dv_mac verification indistinguishably.",
    keywords: "deniability proof pass settings security forge"
  },
  {
    page: "Desktop App Manual",
    href: "desktop-guide.html#desktop-shortcuts",
    title: "Desktop Keyboard Shortcuts",
    snippet: "Complete keyboard map for compose (c), search (/), list navigation (j/k), open (Enter), send (Cmd/Ctrl+Enter), theme (t), and Esc.",
    keywords: "keyboard shortcuts hotkeys c / j k enter esc t"
  },
  {
    page: "Clearnet Hosting",
    href: "clearnet-hosting.html#how-clearnet-urls-work",
    title: "Clearnet Email URLs Without Accounts or MX Records",
    snippet: "How https://mail.example.org/u/alice and alice@mail.example.org replace Postfix account tables and DNS MX records.",
    keywords: "clearnet url email alias mx records self-host without accounts"
  },
  {
    page: "Clearnet Hosting",
    href: "clearnet-hosting.html#beacon-and-endpoints",
    title: "Well-Known Discovery, Zero-Log Web Drop, and HTTP Quorum",
    snippet: "Exact routes: /.well-known/nmep/<handle>, strict-CSP /u/<handle> drop page, and /nmep/v1/quorum HTTP Noise RPC.",
    keywords: "well-known nmep beacon csp web drop /u/ /nmep/v1/quorum"
  },
  {
    page: "Clearnet Hosting",
    href: "clearnet-hosting.html#launch-host-node",
    title: "Initialize Vault and Run anonmail host",
    snippet: "Single-command node startup binding HTTP on 127.0.0.1:8080 behind a public TLS proxy.",
    keywords: "anonmail host http-bind public-url handle"
  },
  {
    page: "Clearnet Hosting",
    href: "clearnet-hosting.html#reverse-proxy-caddy",
    title: "Caddy Reverse Proxy Configuration",
    snippet: "Copy-paste Caddyfile with automatic HTTPS and discarded HTTP access logs.",
    keywords: "caddy caddyfile https tls reverse_proxy zero-log"
  },
  {
    page: "Clearnet Hosting",
    href: "clearnet-hosting.html#reverse-proxy-nginx",
    title: "Nginx Reverse Proxy Configuration",
    snippet: "Copy-paste Nginx TLS server block with access_log off and proxy_pass to 127.0.0.1:8080.",
    keywords: "nginx reverse proxy access_log off ssl tls"
  },
  {
    page: "Clearnet Hosting",
    href: "clearnet-hosting.html#cloudflare-tunnel",
    title: "Cloudflare Tunnel (cloudflared) Setup",
    snippet: "Expose a home node over HTTPS without port forwarding, plus honest Cloudflare TLS termination trade-offs.",
    keywords: "cloudflare tunnel cloudflared ingress home server nat"
  },
  {
    page: "Clearnet Hosting",
    href: "clearnet-hosting.html#tailscale-funnel",
    title: "Tailscale Funnel Setup",
    snippet: "Publish https://<machine>.<tailnet>.ts.net/u/alice via tailscale funnel with zero manual firewall changes.",
    keywords: "tailscale funnel ts.net https zero port forward"
  },
  {
    page: "Clearnet Hosting",
    href: "clearnet-hosting.html#multi-jurisdiction-quorums",
    title: "Multi-Jurisdiction Quorum Pairs and Tor SOCKS5",
    snippet: "Deploy remote anonmail quorum-node hosts and connect daemons with --quorum-pair and --socks5 127.0.0.1:9050.",
    keywords: "quorum-pair quorum-node socks5 tor jurisdiction non-collusion"
  },
  {
    page: "CLI & Airlock",
    href: "cli-and-airlock.html#cli-conventions",
    title: "CLI Conventions and Unix Control Socket",
    snippet: "Owner-only 0o600 unix:// daemon.sock and ~/.anonmail/daemon.ctl control descriptor, safe TTY/0600 passphrases, and Windows --control-bind fallback.",
    keywords: "cli control-file daemon.ctl daemon.sock unix:// loopback conventions"
  },
  {
    page: "CLI & Airlock",
    href: "cli-and-airlock.html#cli-vault-and-daemons",
    title: "CLI Reference: init, host, quorum-node, daemon",
    snippet: "Flag-by-flag reference for vault init, clearnet hosting, Noise-KK quorum peers, and daemon with safe TTY/0600 passphrase files and pinned endpoints.",
    keywords: "init host quorum-node daemon flags passphrase-file outer-pass-file inner-pass-file seal-listen partner-pubkey epoch-ms domain-bits retention"
  },
  {
    page: "CLI & Airlock",
    href: "cli-and-airlock.html#cli-contacts-and-mail",
    title: "CLI Reference: invite, accept, intros, send, inbox, read, burn",
    snippet: "Flag-by-flag reference for authenticated invites, quarantined clearnet intros, cold sends, attachments, inbox listing, burn-on-read, and manual shredding.",
    keywords: "invite accept intros approve-intro reject-intro authenticated auth-token send inbox read burn no-burn attach burn-after-read petname"
  },
  {
    page: "CLI & Airlock",
    href: "cli-and-airlock.html#cli-diagnostics-and-tui",
    title: "CLI Reference: airlock-creds, verify-deniability, status, tui",
    snippet: "Fetch distinct per-session SMTP Token and IMAP Token values, run offline deniability proofs, check partition-neutral status, and use Ratatui TUI.",
    keywords: "airlock-creds smtp token imap token verify-deniability status tui ratatui terminal keybindings"
  },
  {
    page: "CLI & Airlock",
    href: "cli-and-airlock.html#airlock-overview",
    title: "Loopback SMTP (127.0.0.1:2525) and IMAP (127.0.0.1:1143) Airlock",
    snippet: "Connect desktop or terminal mail clients strictly over localhost using petname@anon.local, X-AnonMail-Burn, and IMAP EXPUNGE shredding.",
    keywords: "airlock smtp imap 2525 1143 anon.local expunge x-anonmail-burn"
  },
  {
    page: "CLI & Airlock",
    href: "cli-and-airlock.html#setup-thunderbird",
    title: "Thunderbird Setup Over Loopback Airlock",
    snippet: "Step-by-step manual account configuration for Thunderbird on 127.0.0.1:1143 IMAP and 127.0.0.1:2525 SMTP.",
    keywords: "thunderbird imap smtp manual setup 127.0.0.1"
  },
  {
    page: "CLI & Airlock",
    href: "cli-and-airlock.html#setup-neomutt",
    title: "Neomutt Setup Over Loopback Airlock",
    snippet: "Complete neomuttrc profile for local IMAP, local SMTP, disabled external TLS on loopback, and burn header macro.",
    keywords: "neomutt mutt neomuttrc imap smtp config"
  },
  {
    page: "CLI & Airlock",
    href: "cli-and-airlock.html#setup-aerc",
    title: "aerc Setup Over Loopback Airlock",
    snippet: "Complete accounts.conf section using imap+insecure and smtp+insecure strictly against 127.0.0.1.",
    keywords: "aerc accounts.conf imap+insecure smtp+insecure"
  },
  {
    page: "CLI & Airlock",
    href: "cli-and-airlock.html#scrubbed-metadata",
    title: "Exact Headers, HTML, and Image Metadata Scrubbed",
    snippet: "Strict allowlist stripping of RFC 5322 headers, HTML tags, JPEG APP0..APP15/COM/post-EOI, and PNG ancillary chunks on outbound and inbound paths.",
    keywords: "scrubbed metadata exif gps xmp icc received message-id dkim png jpeg allowlist sanitizer"
  },
  {
    page: "Protocol & Architecture",
    href: "protocol-architecture.html#wire-frame-sizes",
    title: "Wire Handshake and Fixed Frame Sizes",
    snippet: "Exact byte sizes: 80 B each way Noise-NK/KK handshakes, 4608 B write, 256 B ack, dynamic 1024..8448 B PIR query, and 16896 B PIR response.",
    keywords: "wire frame sizes 4608 256 1024 8448 16896 noise-nk noise-kk x25519 padding"
  },
  {
    page: "Protocol & Architecture",
    href: "protocol-architecture.html#purb-byte-layout",
    title: "Byte-Exact 4096-Byte PURB Layout",
    snippet: "Complete byte offsets from 24 B XNonce through 120 B inner header, 3936 B payload capacity, CSPRNG padding, and 16 B Poly1305 tag.",
    keywords: "purb 4096 4056 3936 byte layout xnonce poly1305 merkle_root dv_mac"
  },
  {
    page: "Protocol & Architecture",
    href: "protocol-architecture.html#vault-geometry",
    title: "Headerless 8 MiB + 64 B Vault Geometry",
    snippet: "Exact 8,388,672-byte v3 layout: 64 B salts, exclusive File::try_lock(), unified 2048-block permuted shared pool, A/B roots with crash-safe pending_shred_blocks and full AAD, 7.999976 bits/byte single-snapshot entropy.",
    keywords: "vault geometry v3 8 mib 64 b 8388672 blocks permuted pool pending_shred_blocks single-snapshot entropy"
  },
  {
    page: "Protocol & Architecture",
    href: "protocol-architecture.html#codebase-map",
    title: "6-Crate Rust + Tauri v2 + React Codebase Map",
    snippet: "Responsibility map across anonmail-crypto, anonmail-vault, anonmail-airlock, anonmail-daemon, anonmail-cli, anonmail-desktop, and desktop/.",
    keywords: "crates workspace rust tauri react codebase architecture modules"
  },
  {
    page: "Protocol & Architecture",
    href: "protocol-architecture.html#apple-m4-benchmarks",
    title: "Measured Apple M4 Microbenchmarks (paper_bench.rs)",
    snippet: "Real median and p95 latencies measured on Apple M4 with rustc 1.99.1, mlock active, and production Argon2id.",
    keywords: "benchmarks apple m4 paper_bench latency median p95 us ms"
  },
  {
    page: "Protocol & Architecture",
    href: "protocol-architecture.html#bandwidth-and-ram-scaling",
    title: "Bandwidth and Locked RAM Scaling",
    snippet: "Steady-state 82,608 B/epoch TCP wire (2.75 KB/s at 30 s, B=2) and locked RAM footprint across d=8 (32 MiB), d=10 (128 MiB), d=12 (512 MiB), and d=14 (2048 MiB).",
    keywords: "bandwidth scaling 2.75 kb/s ram 32 mib 128 mib 512 mib 2048 mib"
  },
  {
    page: "Protocol & Architecture",
    href: "protocol-architecture.html#whitepaper-and-spec",
    title: "26-Page Whitepaper PDF and Normative SPEC.md",
    snippet: "Direct links to paper/nmep-paper.pdf (26 pages), paper/nmep-paper.tex, SPEC.md, and benchmark reproduction commands.",
    keywords: "whitepaper pdf latex spec.md tectonic benchmark reproduce"
  },
  {
    page: "Security & Troubleshooting",
    href: "security-and-troubleshooting.html#threat-scenario-selector",
    title: "Interactive Threat Scenario Selector",
    snippet: "Explore Relay Subpoena, ISP Wiretap, Border Laptop Search, Byzantine Poisoner, 2-of-2 Collusion, and Kernel Malware boundaries.",
    keywords: "threat model subpoena wiretap border search poisoner collusion malware"
  },
  {
    page: "Security & Troubleshooting",
    href: "security-and-troubleshooting.html#audit-and-disclosure",
    title: "Audit Status and Vulnerability Disclosure",
    snippet: "Un-audited v0.3.0 reference status and private reporting through GitHub Security Advisories.",
    keywords: "audit security policy vulnerability disclosure advisory"
  },
  {
    page: "Security & Troubleshooting",
    href: "security-and-troubleshooting.html#troubleshoot-mlock",
    title: "Troubleshooting ulimit -l and RLIMIT_MEMLOCK",
    snippet: "Fix mlock warnings on Linux or macOS relays by sizing LimitMEMLOCK and limits.conf above 128 MiB.",
    keywords: "ulimit rlimit_memlock mlock swap memory lock systemd limits.conf"
  },
  {
    page: "Security & Troubleshooting",
    href: "security-and-troubleshooting.html#troubleshoot-gatekeeper-smartscreen",
    title: "Troubleshooting Gatekeeper and Windows SmartScreen",
    snippet: "Verify SHA256SUMS.txt before opening unsigned macOS .dmg or Windows .msi/-setup.exe releases.",
    keywords: "gatekeeper smartscreen unsigned macos windows quarantine sha256sums"
  },
  {
    page: "Security & Troubleshooting",
    href: "security-and-troubleshooting.html#troubleshoot-attachments",
    title: "Multi-Chunk Attachments and Delivery Speed",
    snippet: "Why attachments split into 3936 B chunks queued one per epoch tick and how Merkle verification guarantees integrity.",
    keywords: "attachments chunks 3936 1024 slow delivery merkle_root"
  },
  {
    page: "Security & Troubleshooting",
    href: "security-and-troubleshooting.html#troubleshoot-offline-window",
    title: "The 32-Epoch Offline Retention Window",
    snippet: "Why 32 epochs at 30 s equals 16 minutes of RAM retention and how always-on daemons or tuned retention avoid missed mail.",
    keywords: "offline retention 32 epochs 16 minutes missed mail always on"
  },
  {
    page: "Security & Troubleshooting",
    href: "security-and-troubleshooting.html#troubleshoot-cow-ssd",
    title: "APFS, ZFS, Btrfs, and SSD FTL Caveats",
    snippet: "Physical storage limits on copy-on-write filesystems, SSD wear-leveling, and multi-snapshot differential forensics.",
    keywords: "apfs zfs btrfs cow ssd ftl wear leveling snapshot forensics burn"
  },
  {
    page: "Security & Troubleshooting",
    href: "security-and-troubleshooting.html#troubleshoot-loopback-ctl",
    title: "Loopback Bind, Airlock Auth, Headless Bridge, and Quarantine Troubleshooting",
    snippet: "Resolve NonLoopbackBind errors, 535/NO separate SMTP and IMAP tokens, 401 headless-bridge #token= bootstrap, unix:// control sockets, and quarantined intros.",
    keywords: "nonloopbackbind control file daemon.sock unix:// 535 smtp token imap token 401 #token= quarantined intros socket error"
  }
];
