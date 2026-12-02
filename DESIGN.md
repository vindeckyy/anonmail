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
| `Tab` / `Shift+Tab` | Move focus forward or backward across Contacts, Inbox, Reader, and modal fields |
| `j` / `Down`, `k` / `Up` | Move selection down or up inside the focused list or scroll body |
| `Enter` | Open selected message (triggering burn-on-read confirmation if flagged) or submit active modal |
| `c` | Open Compose modal (`To`, `Subject`, `Burn-on-Read` `Space` toggle, `Body`) |
| `i` | Open Create Invite modal (`nmep1:` post-quantum contact bundle) |
| `a` | Open Accept Invite modal (`Petname` + `nmep1:` URI) |
| `b` | Open Burn Confirmation modal to shred selected message blocks on disk |
| `r` | Refresh contacts, inbox, and epoch counters from the local daemon |
| `t` | Toggle live between `Obsidian Slate` (Dark) and `Archival Paper` (Light) |
| `Esc` | Dismiss active modal or status alert and restore previous pane focus |
| `q` | Quit TUI cleanly |

## Required States (R-27)

- **Empty Contacts**: `"No contacts yet. Press [i] to generate an nmep1 invite or [a] to accept one."`
- **Empty Inbox**: `"No messages in this vault partition. Press [c] to queue an email or wait for the next epoch seal."`
- **Waiting / Loading**: Epoch Heartbeat displays real pending outbound chunk count (`Queued: N chunks, awaiting Epoch #E seal in Ts`) with zero invented placeholder metrics.
- **Error State**: Inline banner prefixed `[ERR]` naming the concrete failure (such as daemon socket offline or empty required form field) and the exact recovery command.

## Clearnet Drop Web Page Specification (`GET /u/<handle>`)

The self-hosted HTTP gateway renders an offline-capable HTML5 Clearnet Drop page sharing the exact `Obsidian Slate` and `Archival Paper` WCAG AA palettes (`ENERGY 1 / RHYTHM 2 / MOTION 1`):

- **Semantic document structure (`R-39`)**: Declares `<html lang="en">`, unique `<title>`, `<header>`, `<nav>`, `<main>`, `<footer>`, single `<h1>`, sequential `<h2>` headings, visible `<label for>` bindings on every control, and strict CSP (`default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; base-uri 'none'`).
- **Interaction affordances and reduced motion (`R-19`, `R-32`, `R-39`)**: Applies `cursor: pointer` across enabled buttons/links/checkbox labels, `:focus-visible` `3px` high-contrast outlines, distinct `:hover` and `:active` states, and `@media (prefers-reduced-motion: reduce)` disabling transitions.
- **Responsive three-state reflow (`R-03`, `44x44px` tap targets)**: Uses fluid `clamp()` type and collapses cleanly across `< 640px` (single column stack), `640px..960px` (two-column verification strip above compose form), and `>= 960px` (asymmetric side-by-side layout), enforcing `min-height: 44px; min-width: 44px;` with `>= 10px` gaps on all interactive controls.
- **Functional theme toggle (`R-21`, `R-34`)**: Ships working client-side theme switching between `data-theme="dark"` (`Obsidian Slate`) and `data-theme="light"` (`Archival Paper`), verified across both modes.

