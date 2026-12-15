# AnonMail TUI Design Specification

## Design Read

Reading this as a local cryptographic mail terminal for privacy-conscious operators, in a quiet utilitarian archival style, dial `ENERGY 1 / RHYTHM 2 / MOTION 1`.

## Core Visual Decisions (R-31 Rationale)

- **Dual functional themes (R-21, R-25, R-29, R-34)**: Operators run terminal clients in both low-light workspaces and daylight environments, so the TUI ships two complete palettes (`Obsidian Slate` dark default and `Archival Paper` light mode) toggled live with `t`, capped at two neutral surfaces, one primary ink, one muted ink, one semantic accent, and one alert color.
- **Asymmetric three-column workspace (R-05, R-20)**: Mail triage moves left to right from contact verification (`22%` width) to envelope queue (`33%` width) to message reading and composition (`45%` width), matching operator scanning weight rather than uniform stat cards.
- **Single-accent identity motif (R-01, R-31)**: Warm brass (`#D49B35` dark) or deep bronze (`#8A5600` light) appears strictly on the active pane border (`[FOCUS]`) and live epoch seal status so focus and epoch readiness stand out without decorative noise.
- **Typography and labels (R-06, R-09)**: Monospace terminal layout relies on sentence-case pane titles and explicit bracketed state tokens (`[SEALED]`, `[QUEUED]`, `[BURN]`, `[PENDING-INTRO]`, `[ERR]`) rather than decorative dots or wide-tracked uppercase banners.
- **Static calm motion (R-19)**: `MOTION 1` restricts transitions to immediate keyboard focus updates and epoch tick updates with zero background spinners or pulsing loops.

## Verified WCAG AA Color Palettes

Every pairing below was verified with `antislop-human/contrast-check.py` (minimum `4.5:1` for normal text).

### Obsidian Slate (Dark Default)

| Token | Hex | Paired Against | Measured Ratio | Verdict |
|---|---|---|---|---|
| Canvas background | `#0F1215` | Primary ink `#ECEFF4` | `16.30:1` | PASS AA |
| Panel surface | `#171C21` | Primary ink `#ECEFF4` | `14.88:1` | PASS AA |
| Muted metadata | `#9AA5B4` | Canvas `#0F1215` | `7.53:1` | PASS AA |
| Muted metadata | `#9AA5B4` | Panel `#171C21` | `6.87:1` | PASS AA |
| Accent (focus / seal) | `#D49B35` | Canvas `#0F1215` | `7.64:1` | PASS AA |
| Accent (focus / seal) | `#D49B35` | Panel `#171C21` | `6.97:1` | PASS AA |
| Alert (`[BURN]` / `[ERR]`) | `#F07167` | Panel `#171C21` | `5.93:1` | PASS AA |

### Archival Paper (Light Theme via `t`)

| Token | Hex | Paired Against | Measured Ratio | Verdict |
|---|---|---|---|---|
| Canvas background | `#F7F5F0` | Primary ink `#181A1D` | `16.00:1` | PASS AA |
| Panel surface | `#EDE9E0` | Primary ink `#181A1D` | `14.39:1` | PASS AA |
| Muted metadata | `#525860` | Canvas `#F7F5F0` | `6.59:1` | PASS AA |
| Muted metadata | `#525860` | Panel `#EDE9E0` | `5.93:1` | PASS AA |
| Accent (focus / seal) | `#8A5600` | Canvas `#F7F5F0` | `5.65:1` | PASS AA |
| Accent (focus / seal) | `#8A5600` | Panel `#EDE9E0` | `5.08:1` | PASS AA |
| Alert (`[BURN]` / `[ERR]`) | `#B42318` | Panel `#EDE9E0` | `5.43:1` | PASS AA |

## Responsive Terminal Breakpoints (R-03)

- **Wide viewports (`>= 96` columns)**: Full 3-column horizontal split (`22%` Contacts | `33%` Inbox | `45%` Reader) above the 2-line Epoch Heartbeat and keybinding bar.
- **Narrow viewports (`< 96` columns, tested at `80x24`)**: Switches automatically to a focused stacked layout showing a compact 3-line summary header for inactive panes and full-width vertical space for the focused pane so text wraps cleanly with zero horizontal truncation.

## Keyboard Map and Accessibility (R-26, R-32, R-39)

| Key | Action |
|---|---|
| `1` / `2` / `3` | Switch focus directly to Contacts (`1`), Inbox (`2`), or Reader (`3`) pane |
| `Tab` / `Shift+Tab` | Move focus forward or backward across Contacts, Inbox, Reader, and modal fields (`BackTab` navigates backward) |
| `j` / `Down`, `k` / `Up` | Move selection down or up inside the focused list (with stateful scrolling) or scroll body |
| `Enter` | Open selected message (showing the unconditional `BurnReadConfirm` modal if flagged `burn_after_read`) or submit active modal |
| `c` | Open Compose modal (`To`, `Subject`, `Burn-on-Read` `Space` toggle, multiline `Body`) |
| `i` | Open Create Invite modal (`nmep1:` v2 authenticated post-quantum contact bundle with OOB auth token) |
| `a` | Open Accept Invite modal (`Petname` + `nmep1:` URI + optional auth token) |
| `b` | Open Burn Confirmation modal to shred selected message blocks on disk |
| `r` | Refresh contacts, inbox, and epoch counters from the local daemon |
| `t` | Toggle live between `Obsidian Slate` (Dark) and `Archival Paper` (Light) |
| `Esc` | Dismiss active modal or status alert and restore previous pane focus |
| `q` / `Ctrl+C` | Quit TUI cleanly (zeroizing modal secrets and restoring terminal state) |

## Required States (R-27)

- **Partition-neutral chrome and RAII cleanup**: The TUI status bar displays `[Unlocked Vault]` without leaking Outer vs. Inner partition identity, enforces an explicit burn-on-read confirmation modal (`BurnReadConfirm`), and installs an RAII terminal guard so panics or early exits always leave raw mode and alternate screen cleanly.
- **Empty Contacts**: `"No contacts yet. Press [i] to generate an nmep1 invite or [a] to accept one."`
- **Empty Inbox**: `"No messages in this vault. Press [c] to queue an email or wait for the next epoch seal."`
- **Waiting / Loading**: Epoch Heartbeat displays real pending outbound chunk count (`Queued: N chunks, awaiting Epoch #E seal in Ts`) with zero invented placeholder metrics.
- **Error State**: Inline banner prefixed `[ERR]` naming the concrete failure (such as daemon socket offline or empty required form field) and the exact recovery command.

## Clearnet Drop Web Page Specification (`GET /u/<handle>`)

The self-hosted HTTP gateway renders an offline-capable HTML5 Clearnet Drop page sharing the exact `Obsidian Slate` and `Archival Paper` WCAG AA palettes (`ENERGY 1 / RHYTHM 2 / MOTION 1`):

- **Semantic document structure (`R-39`)**: Declares `<html lang="en">`, unique `<title>`, `<header>`, `<nav>`, `<main>`, `<footer>`, single `<h1>`, sequential `<h2>` headings, visible `<label for>` bindings on every control, and strict CSP (`default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`) with static same-origin CSS/JS assets, CSRF protection, and sliding-window rate limits.
- **Interaction affordances and reduced motion (`R-19`, `R-32`, `R-39`)**: Applies `cursor: pointer` across enabled buttons/links/checkbox labels, `:focus-visible` `3px` high-contrast outlines, distinct `:hover` and `:active` states, and `@media (prefers-reduced-motion: reduce)` disabling transitions.
- **Responsive three-state reflow (`R-03`, `44x44px` tap targets)**: Uses fluid `clamp()` type and collapses cleanly across `< 640px` (single column stack), `640px..960px` (two-column verification strip above compose form), and `>= 960px` (asymmetric side-by-side layout), enforcing `min-height: 44px; min-width: 44px;` with `>= 10px` gaps on all interactive controls.
- **Functional theme toggle (`R-21`, `R-34`)**: Ships working client-side theme switching between `data-theme="dark"` (`Obsidian Slate`) and `data-theme="light"` (`Archival Paper`), verified across both modes.

## AnonMail Cross-Platform Desktop Client (Tauri v2 + React)

### Design Read

Reading this as: cross-platform desktop mail workspace for privacy-conscious operators, in an archival utilitarian three-pane mail style, dial `ENERGY 2 / RHYTHM 2 / MOTION 2`.

`ENERGY 2` separates navigation, message triage, reading, and cryptographic state without decorative gradients or marketing chrome. `RHYTHM 2` establishes a three-pane mail workspace broken deliberately by a collapsible navigation rail, expandable cryptographic inspection panels, and a bottom-right docked compose window. `MOTION 2` restricts animation to functional transitions (sidebar collapse, modal or sheet open and close, compose dock minimize and restore, and hover or focus feedback), all disabled under `@media (prefers-reduced-motion: reduce)`.

### Structural Alignment and Custom Visual Identity (R-30, R-31)

The desktop client adopts Proton Mail web client structural ergonomics so operators can triage mail immediately: a collapsible left folder and label rail, a searchable middle message list with `Comfortable` and `Compact` density toggles, a right reading workspace, and a bottom-right docked floating compose window.

To prevent cloning another mail product (`R-30`) and satisfy `R-31`, every visual choice ties directly to AnonMail's local cryptographic model:

| Decision Area | Purpose and Rationale (R-31) |
|---|---|
| Stepped surface hierarchy | Distinct `#0F1215`, `#151A20`, and `#1B222A` dark surfaces and `#F7F5F0`, `#F2EFE9`, and `#FFFFFF` light surfaces separate navigation, list triage, and reading without heavy shadows or glassmorphism blur |
| Single semantic accent | Warm brass (`#D49B35` on dark) and deep bronze (`#8A5600` on light) highlight active navigation, primary compose or send controls, and epoch seal status while keeping reading surfaces calm |
| Dual functional palettes | Shipping both `Obsidian` (dark default) and `Archival Paper` (light mode) supports low-light and daylight rooms with matching contrast guarantees (`R-21`, `R-25`, `R-34`) |
| Typography hierarchy | System sans-serif prose paired with monospace strictly for hex fingerprints, `nmep1:` URIs, epoch counters, and shortcut labels preserves legibility without terminal-only styling (`R-06`) |
| Custom geometric SVG icons | Inline geometric SVG icons (`aria-hidden="true"`) paired with explicit text labels communicate folders, locks, burns, and network controls without stock icon packs or emojis (`R-04`) |
| Explicit cryptographic gates | Dedicated views for vault setup, `Burn-on-read` shred confirmation, click-to-preview sanitized attachments, `Epoch Heartbeat` telemetry (`30_000 ms` default), non-dismissible collocated quorum warnings, quarantined clearnet intro review, and local authorship deniability verification keep protocol boundaries clear in daily use |
| Bounded elevation | Thin surface borders carry standard pane separation while elevated shadows apply only to the docked floating compose window and modal overlays (`R-12`, `R-19`) |

### Verified WCAG AA Color Palettes (Obsidian and Archival Paper)

Every foreground and surface pairing below was verified using `python3 ~/.gemini/config/plugins/antislop/skills/antislop-human/contrast-check.py` against the WCAG 2.x normal-text threshold (`4.5:1`) and large-text threshold (`3.0:1`).

#### Obsidian (Dark Default)

Surfaces: Rail `#0F1215`, Message List `#151A20`, Reader and Card `#1B222A`.

| Role | Foreground Hex | Paired Surface | Measured Ratio | Verdict |
|---|---|---|---|---|
| Primary text | `#ECEFF4` | Rail `#0F1215` | `16.30:1` | PASS AA |
| Primary text | `#ECEFF4` | Message List `#151A20` | `15.18:1` | PASS AA |
| Primary text | `#ECEFF4` | Reader and Card `#1B222A` | `13.92:1` | PASS AA |
| Muted metadata | `#9AA5B4` | Rail `#0F1215` | `7.53:1` | PASS AA |
| Muted metadata | `#9AA5B4` | Message List `#151A20` | `7.01:1` | PASS AA |
| Muted metadata | `#9AA5B4` | Reader and Card `#1B222A` | `6.43:1` | PASS AA |
| Accent (focus / primary / seal) | `#D49B35` | Rail `#0F1215` | `7.64:1` | PASS AA |
| Accent (focus / primary / seal) | `#D49B35` | Message List `#151A20` | `7.11:1` | PASS AA |
| Accent (focus / primary / seal) | `#D49B35` | Reader and Card `#1B222A` | `6.52:1` | PASS AA |
| On-accent ink | `#0F1215` | Accent button `#D49B35` | `7.64:1` | PASS AA |
| Alert (burn / error) | `#F07167` | Rail `#0F1215` | `6.50:1` | PASS AA |
| Alert (burn / error) | `#F07167` | Message List `#151A20` | `6.05:1` | PASS AA |
| Alert (burn / error) | `#F07167` | Reader and Card `#1B222A` | `5.55:1` | PASS AA |

#### Archival Paper (Light Theme via Header Toggle or `t`)

Surfaces: Rail `#F7F5F0`, Message List `#F2EFE9`, Reader and Card `#FFFFFF`.

| Role | Foreground Hex | Paired Surface | Measured Ratio | Verdict |
|---|---|---|---|---|
| Primary text | `#181A1D` | Rail `#F7F5F0` | `16.00:1` | PASS AA |
| Primary text | `#181A1D` | Message List `#F2EFE9` | `15.19:1` | PASS AA |
| Primary text | `#181A1D` | Reader and Card `#FFFFFF` | `17.44:1` | PASS AA |
| Muted metadata | `#525860` | Rail `#F7F5F0` | `6.59:1` | PASS AA |
| Muted metadata | `#525860` | Message List `#F2EFE9` | `6.26:1` | PASS AA |
| Muted metadata | `#525860` | Reader and Card `#FFFFFF` | `7.18:1` | PASS AA |
| Accent (focus / primary / seal) | `#8A5600` | Rail `#F7F5F0` | `5.65:1` | PASS AA |
| Accent (focus / primary / seal) | `#8A5600` | Message List `#F2EFE9` | `5.36:1` | PASS AA |
| Accent (focus / primary / seal) | `#8A5600` | Reader and Card `#FFFFFF` | `6.16:1` | PASS AA |
| On-accent ink | `#F7F5F0` | Accent button `#8A5600` | `5.65:1` | PASS AA |
| Alert (burn / error) | `#B42318` | Rail `#F7F5F0` | `6.03:1` | PASS AA |
| Alert (burn / error) | `#B42318` | Message List `#F2EFE9` | `5.73:1` | PASS AA |
| Alert (burn / error) | `#B42318` | Reader and Card `#FFFFFF` | `6.57:1` | PASS AA |

### Responsive Three-State Reflow (R-03)

All breakpoints enforce zero horizontal overflow (`scrollWidth <= innerWidth`), interactive control targets of at least `44px`, visible `<label htmlFor>` associations, and `3px` `:focus-visible` outlines.

| Breakpoint | Layout Mode | Navigation and Reading Behavior |
|---|---|---|
| `< 720px` | Single-pane mobile stack | Navigation moves into a slide-over drawer sheet (`aria-expanded`, closed via `Escape`); selecting a message transitions from the list to the reader with an explicit back button; the docked compose window fits within viewport bounds |
| `720px..1100px` | Two-pane compact workspace | The collapsible folder and view rail pairs with either the active message list or reader workspace so columns preserve readable line widths without horizontal scrolling |
| `>= 1100px` | Three-pane desktop workspace | Shows the collapsible left folder and label rail, middle searchable message list (Column or Row split with `Comfortable` and `Compact` density), right reading workspace, and bottom-right docked compose window |

### Keyboard Shortcut Map (R-32, R-39)

Standard `Tab` and `Shift+Tab` traversal moves through all interactive controls in visual order. Single-key shortcuts yield when focus sits inside text inputs or textareas, while `Cmd/Ctrl+Enter` and `Esc` remain active in compose and modal dialogs.

| Shortcut | Action |
|---|---|
| `c` | Open the docked floating compose window (`New message`) |
| `/` | Focus the message list search input |
| `j` / `k` | Move selection down or up through the message list |
| `Enter` | Open the selected message (displaying the burn-on-read gate when flagged) or activate the focused control |
| `Esc` | Close the open modal, mobile navigation drawer, or active compose window |
| `Cmd/Ctrl+Enter` | Queue encrypted send from the active compose window |
| `t` | Toggle live between `Obsidian` (dark) and `Archival Paper` (light) themes |

### Required Desktop States and Accessibility (R-27, R-39)

| State or Requirement | Desktop Behavior |
|---|---|
| Onboarding and partition-neutral header | Presents `Create New Vault` (primary and secondary passphrases, `>= 12` bytes, derived strictly under production Argon2id `131_072 KiB`, `t = 3`, `p = 4` with `Zeroizing` memory; no fast-KDF bypass) alongside `Unlock Existing Vault` (including optional `socks5_proxy` override before tick 0), clearing React passphrase state immediately on submit, flushing sensitive clipboard/session state on any lock transition, and displaying partition-neutral `Unlocked Vault` and `Lock Vault` controls in the header |
| Security warnings and CSP | Enforces strict Tauri CSP (`default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self' ipc: http://ipc.localhost https://ipc.localhost; base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors 'none'`) and least-privilege Tauri capabilities, displays a non-dismissible warning when Peer 0 and Peer 1 are collocated, blocks active attachments and enforces upfront 3.8 MiB PURB caps in compose, gates sanitized JPEG/PNG attachment rendering behind explicit click-to-preview, and authenticates `--headless-bridge` via a per-launch `0o600` bearer token |
| Empty states | Empty folders, filtered searches, message reader, and contacts display clear next-step instructions instead of blank panels |
| Loading and waiting states | Live `Epoch Heartbeat` telemetry polls real RPC state (`epoch_now`, `last_sealed_epoch`, `real_ticks`, `chaff_ticks`, and `queued_outbound_chunks`) with zero invented counters |
| Error states | RPC errors, form validation issues, and burn warnings display inline using alert colors (`#F07167` or `#B42318`) with actionable recovery controls |
| Control accessibility | Enabled actions use native `<button>` or `<a href>` elements with `cursor: pointer`, distinct hover, active, and disabled states, and `aria-hidden="true"` on decorative icons |

### README Status Badge and Screenshot Gallery Rationale (R-09, R-31, R-40)

| README Element | One-Line Purpose Reason (R-09, R-31) |
|---|---|
| `Release` status badge (`R-09`, `R-31`) | Gives operators a direct status check and one-click path to prebuilt installers in the `#0F1215` and `#D49B35` Obsidian Slate palette with explicit `width` and `height="20"` attributes (`R-40`). |
| `Docs` GitHub Pages badge (`R-09`, `R-31`) | Links readers straight from the repository header to the 7-page static documentation site (`https://vindeckyy.github.io/anonmail/`) in matching `#0F1215` and `#D49B35` Obsidian Slate styling with explicit `width="122"` and `height="20"` attributes (`R-40`). |
| `Paper` whitepaper badge (`R-09`, `R-31`) | Links directly to `paper/nmep-paper.pdf` in matching `#0F1215` and `#D49B35` Obsidian Slate badge styling with explicit `width="120"` and `height="20"` attributes (`R-40`). |
| Full-width hero shot (`02-inbox-compose-dark.png`) | Leads the README with the primary three-pane `Inbox`, `MessageReader`, and EXIF-scrubbing `FloatingCompose` dock in `Obsidian` dark mode so core triage and sanitization appear immediately (`R-31`, `R-40`). |
| Whitepaper page-1 preview (`assets/paper-page1.png`) | Displays a clickable `760x984` (`R-40`) first-page thumbnail inside the README whitepaper section so readers inspect the title, abstract, and table of contents before opening the full `26`-page PDF (`R-09`, `R-31`). |
| `2x2` comparison grid (`03`, `01`, `04`, `06`) | Pairs `Archival Paper` light mode, dual-partition vault onboarding, `Contacts & Beacons`, and the `Authorship Deniability Proof` `PASS` state at `700x438` (`R-40`) with concise captions (`R-09`) instead of verbose prose stacks. |
| `Network & Airlock` architecture shot (`05-network-airlock.png`) | Placed inside the desktop client section to link Tauri v2 build setup directly to live `Epoch Heartbeat` telemetry, quorum pair status, and `127.0.0.1` SMTP/IMAP airlock bindings (`R-31`). |

## Documentation Website (GitHub Pages Static Site)

### Design Read

Reading this as a self-contained static documentation manual serving both everyday mail operators and protocol engineers, in an archival utilitarian reading layout, dial `ENERGY 2 / RHYTHM 2 / MOTION 1`.

`ENERGY 2` separates chapter navigation, prose reading, code recipes, and interactive protocol explanations with thin stepped borders instead of gradients or third-party assets. `RHYTHM 2` anchors a structured documentation shell broken intentionally by paired `In Plain English` and `Under the Hood` callouts, the interactive 4-step simulator, and the threat scenario matrix. `MOTION 1` limits movement to immediate focus outlines, button hover/active feedback, and drawer open/close transitions, all disabled under `@media (prefers-reduced-motion: reduce)`.

### Verified WCAG AA Palette Contrast (`docs/assets/styles.css`)

All foreground, accent, status, and control-border pairings across both `Obsidian Slate` (dark default) and `Archival Paper` (light mode persisted via `localStorage`) were verified using `antislop-human/contrast-check.py` (normal text `>= 4.5:1`, non-text control borders `>= 3.0:1`).

| Theme | Role | Foreground Hex | Paired Surface(s) | Measured Ratios | Verdict |
|---|---|---|---|---|---|
| Obsidian Slate (Dark) | Primary text | `#ECEFF4` | Canvas `#0F1215`, Panel `#151A20`, Card `#1B222A` | `16.30:1`, `15.18:1`, `13.92:1` | PASS AA |
| Obsidian Slate (Dark) | Muted text | `#9AA5B4` | Canvas `#0F1215`, Panel `#151A20`, Card `#1B222A` | `7.53:1`, `7.01:1`, `6.43:1` | PASS AA |
| Obsidian Slate (Dark) | Accent & links | `#D49B35` | Canvas `#0F1215`, Panel `#151A20`, Card `#1B222A` | `7.64:1`, `7.11:1`, `6.52:1` | PASS AA |
| Obsidian Slate (Dark) | On-accent ink | `#0F1215` | Accent fill `#D49B35` | `7.64:1` | PASS AA |
| Obsidian Slate (Dark) | Alert / Pass | `#F07167` / `#6AD09D` | Canvas `#0F1215`, Panel `#151A20`, Card `#1B222A` | `6.50:1..5.55:1` / `9.95:1..8.50:1` | PASS AA |
| Obsidian Slate (Dark) | Control border | `#748191` | Canvas `#0F1215`, Panel `#151A20`, Card `#1B222A` | `4.73:1`, `4.41:1`, `4.04:1` | PASS AA (`>= 3.0:1`) |
| Archival Paper (Light) | Primary text | `#181A1D` | Canvas `#F7F5F0`, Panel `#EDE9E0`, Card `#FFFFFF` | `16.00:1`, `14.39:1`, `17.44:1` | PASS AA |
| Archival Paper (Light) | Muted text | `#525860` | Canvas `#F7F5F0`, Panel `#EDE9E0`, Card `#FFFFFF` | `6.59:1`, `5.93:1`, `7.18:1` | PASS AA |
| Archival Paper (Light) | Accent & links | `#8A5600` | Canvas `#F7F5F0`, Panel `#EDE9E0`, Card `#FFFFFF` | `5.65:1`, `5.08:1`, `6.16:1` | PASS AA |
| Archival Paper (Light) | On-accent ink | `#F7F5F0` | Accent fill `#8A5600` | `5.65:1` | PASS AA |
| Archival Paper (Light) | Alert / Pass | `#B42318` / `#166534` | Canvas `#F7F5F0`, Panel `#EDE9E0`, Card `#FFFFFF` | `6.03:1..6.57:1` / `6.54:1..7.13:1` | PASS AA |
| Archival Paper (Light) | Control border | `#666B73` | Canvas `#F7F5F0`, Panel `#EDE9E0`, Card `#FFFFFF` | `4.92:1`, `4.43:1`, `5.36:1` | PASS AA (`>= 3.0:1`) |

### Responsive Three-State Breakpoints (`R-03`, `R-39`)

Every viewport enforces zero horizontal overflow (`scrollWidth <= innerWidth` including `200%` desktop and text zoom), `44x44px` minimum interactive targets, `3px` `:focus-visible` outlines, `cursor: pointer` on enabled controls, and deferred local scripts with zero third-party CDNs.

| Breakpoint | Layout Structure | Navigation and Reading Behavior |
|---|---|---|
| `< 720px` | Single-column mobile stack | Compact header exposes a labeled `Menu` button (`>= 44x44px`, `aria-expanded`, closed on `Escape` or backdrop click) opening the slide-over chapter drawer, paired with an inline `<details>` `On this page` disclosure |
| `720px..1080px` | Two-column tablet and laptop workspace | Persistent left chapter navigation rail pairs with the main prose column and inline `<details>` page index while keeping tables horizontally scrollable inside bounded wrappers |
| `>= 1080px` | Three-column wide desktop layout | Displays the left chapter rail, centered prose column (`74ch` measure), and sticky right `On this page` IntersectionObserver tracker simultaneously |

### Interactive Features and `R-09` / `R-31` Rationale

| Feature or Asset | Purpose and Rationale (`R-09`, `R-31`, `R-27`, `R-32`) |
|---|---|
| Reading Lens (`Complete Guide`, `Plain-English Focus`, `Technical & CLI Focus`) | Serves non-cryptographers and systems engineers on the same URL without duplicating pages; non-selected boxes collapse behind per-block `Show` toggles while keeping every heading intact (`R-31`) |
| 4-Step NMEP/1 Protocol Simulator (`docs/index.html`) | Demonstrates live bitwise XOR cancellation across real writes, idle chaff ticks, `verify_cs` poisoning rejection, 2-server XOR-PIR recovery, and offline recipient PURB forgery so core guarantees stay concrete (`R-26`, `R-27`) |
| Instant Search Modal (`/` key or `Search docs` button) | Opens a native `<dialog>` with a visible `<label for="docs-search-input">`, clickable starting suggestions, live client-side filtering across all 7 pages, explicit no-match recovery terms, and `Escape` dismissal (`R-27`, `R-32`) |
| 6-Scenario Threat Selector (`docs/security-and-troubleshooting.html`) | Lets operators compare protected vs exposed surfaces across relay subpoenas, ISP wiretaps, border searches, slab poisoners, 2-of-2 collusion, and kernel malware without wading through monolithic walls of text (`R-31`) |
| `Docs` README badge (`width="122" height="20"`) | Gives visitors arriving at `README.md` an unmistakable, palette-matched entry point to the live static documentation site while preserving strict `R-09` brevity and `R-40` explicit image dimensions |

