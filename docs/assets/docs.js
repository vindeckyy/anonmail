/* AnonMail Documentation Interactive Runtime
 * Loaded with defer; zero external dependencies.
 */
(function () {
  "use strict";

  const THEME_KEY = "anonmail-docs-theme";
  const LENS_KEY = "anonmail-docs-lens";
  const SUGGESTED_TERMS = [
    "VDPF",
    "Clearnet URL",
    "burn-on-read",
    "ulimit -l",
    "Thunderbird",
    "dv_mac",
    "Gatekeeper",
    "ML-KEM-768"
  ];

  function announce(msg) {
    const region = document.getElementById("docs-announcer");
    if (!region) return;
    region.textContent = "";
    window.requestAnimationFrame(function () {
      region.textContent = msg;
    });
  }

  /* 1. Theme Persistence (Obsidian Slate dark / Archival Paper light) */
  function initTheme() {
    const root = document.documentElement;
    let saved = "dark";
    try {
      const stored = window.localStorage.getItem(THEME_KEY);
      if (stored === "light" || stored === "dark") {
        saved = stored;
      }
    } catch (_) {
      saved = "dark";
    }
    applyTheme(saved, false);

    const toggleBtn = document.getElementById("theme-toggle-btn");
    if (toggleBtn) {
      toggleBtn.addEventListener("click", function () {
        const current = root.dataset.theme === "light" ? "light" : "dark";
        const next = current === "dark" ? "light" : "dark";
        applyTheme(next, true);
      });
    }
  }

  function applyTheme(theme, persist) {
    document.documentElement.dataset.theme = theme;
    if (persist) {
      try {
        window.localStorage.setItem(THEME_KEY, theme);
      } catch (_) {}
    }
    const toggleBtn = document.getElementById("theme-toggle-btn");
    if (toggleBtn) {
      const isLight = theme === "light";
      toggleBtn.setAttribute("aria-pressed", String(isLight));
      toggleBtn.textContent = isLight ? "Dark theme" : "Light theme";
      toggleBtn.setAttribute(
        "aria-label",
        isLight ? "Switch to Obsidian Slate dark theme" : "Switch to Archival Paper light theme"
      );
    }
    if (persist) {
      announce(
        theme === "light"
          ? "Switched to Archival Paper light theme."
          : "Switched to Obsidian Slate dark theme."
      );
    }
  }

  /* 2. Reading Lens Filter (Complete Guide | Plain-English Focus | Technical & CLI Focus) */
  function initLens() {
    let saved = "complete";
    try {
      const stored = window.localStorage.getItem(LENS_KEY);
      if (stored === "complete" || stored === "plain" || stored === "tech") {
        saved = stored;
      }
    } catch (_) {
      saved = "complete";
    }

    // Wire per-block expand/collapse toggles on every .lens-block
    const blocks = document.querySelectorAll(".lens-block");
    blocks.forEach(function (block) {
      const head = block.querySelector(".lens-head");
      if (!head || head.querySelector(".lens-toggle")) return;
      const isTech = block.classList.contains("lens-tech");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "lens-toggle";
      btn.setAttribute("aria-expanded", "false");
      btn.textContent = isTech ? "Show technical details" : "Show plain English";
      btn.addEventListener("click", function () {
        const open = block.classList.toggle("lens-open");
        btn.setAttribute("aria-expanded", String(open));
        btn.textContent = open
          ? isTech
            ? "Hide technical details"
            : "Hide plain English"
          : isTech
            ? "Show technical details"
            : "Show plain English";
      });
      head.appendChild(btn);
    });

    applyLens(saved, false);

    const lensBtns = document.querySelectorAll("[data-lens-choice]");
    lensBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        const choice = btn.getAttribute("data-lens-choice");
        if (choice) {
          applyLens(choice, true);
        }
      });
    });
  }

  function applyLens(lens, persist) {
    document.documentElement.dataset.lens = lens;
    if (persist) {
      try {
        window.localStorage.setItem(LENS_KEY, lens);
      } catch (_) {}
    }

    // Reset manual block overrides whenever global reading lens changes
    document.querySelectorAll(".lens-block").forEach(function (block) {
      block.classList.remove("lens-open");
      const btn = block.querySelector(".lens-toggle");
      if (btn) {
        const isTech = block.classList.contains("lens-tech");
        btn.setAttribute("aria-expanded", "false");
        btn.textContent = isTech ? "Show technical details" : "Show plain English";
      }
    });

    document.querySelectorAll("[data-lens-choice]").forEach(function (btn) {
      const active = btn.getAttribute("data-lens-choice") === lens;
      btn.setAttribute("aria-pressed", String(active));
    });

    if (persist) {
      const names = {
        complete: "Complete Guide lens active: showing plain-English and technical sections.",
        plain: "Plain-English Focus active: technical boxes collapsed with Show buttons.",
        tech: "Technical and CLI Focus active: plain-English boxes collapsed with Show buttons."
      };
      announce(names[lens] || "Reading lens updated.");
    }
  }

  /* 3. Mobile Navigation Drawer */
  function initMobileDrawer() {
    const toggle = document.getElementById("mobile-menu-btn");
    const drawer = document.getElementById("chapter-drawer");
    const closeBtn = document.getElementById("drawer-close-btn");
    const backdrop = document.getElementById("drawer-backdrop");
    if (!toggle || !drawer) return;

    function openDrawer() {
      drawer.classList.add("is-open");
      toggle.setAttribute("aria-expanded", "true");
      if (closeBtn) closeBtn.focus();
    }

    function closeDrawer(restoreFocus) {
      if (!drawer.classList.contains("is-open")) return;
      drawer.classList.remove("is-open");
      toggle.setAttribute("aria-expanded", "false");
      if (restoreFocus) toggle.focus();
    }

    toggle.addEventListener("click", function () {
      if (drawer.classList.contains("is-open")) {
        closeDrawer(true);
      } else {
        openDrawer();
      }
    });

    if (closeBtn) {
      closeBtn.addEventListener("click", function () {
        closeDrawer(true);
      });
    }
    if (backdrop) {
      backdrop.addEventListener("click", function () {
        closeDrawer(true);
      });
    }

    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && drawer.classList.contains("is-open")) {
        closeDrawer(true);
      }
    });
  }

  /* 4. Accessible Instant Search Modal ("/" shortcut or button) */
  function initSearch() {
    const openBtn = document.getElementById("search-open-btn");
    const dialog = document.getElementById("docs-search-dialog");
    const closeBtn = document.getElementById("search-close-btn");
    const input = document.getElementById("docs-search-input");
    const resultsWrap = document.getElementById("docs-search-results");
    const statusEl = document.getElementById("docs-search-status");

    if (!dialog || !input || !resultsWrap || !statusEl) return;

    let lastTrigger = openBtn;

    function openSearch(trigger) {
      lastTrigger = trigger || openBtn;
      if (typeof dialog.showModal === "function") {
        if (!dialog.open) dialog.showModal();
      } else {
        dialog.setAttribute("open", "");
      }
      renderSearch(input.value);
      input.focus();
      input.select();
    }

    function closeSearch() {
      if (typeof dialog.close === "function" && dialog.open) {
        dialog.close();
      } else {
        dialog.removeAttribute("open");
      }
      if (lastTrigger && typeof lastTrigger.focus === "function") {
        lastTrigger.focus();
      }
    }

    if (openBtn) {
      openBtn.addEventListener("click", function () {
        openSearch(openBtn);
      });
    }

    if (closeBtn) {
      closeBtn.addEventListener("click", closeSearch);
    }

    dialog.addEventListener("click", function (e) {
      if (e.target === dialog) {
        closeSearch();
      }
    });

    dialog.addEventListener("cancel", function (e) {
      e.preventDefault();
      closeSearch();
    });

    dialog.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && dialog.open) {
        e.preventDefault();
        closeSearch();
      }
    });

    document.addEventListener("keydown", function (e) {
      if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey) return;
      const tag = document.activeElement ? document.activeElement.tagName : "";
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (document.activeElement && document.activeElement.isContentEditable) return;
      e.preventDefault();
      openSearch(document.activeElement);
    });

    input.addEventListener("input", function () {
      renderSearch(input.value);
    });

    function buildSuggestions() {
      const box = document.createElement("div");
      box.className = "search-suggestions";
      SUGGESTED_TERMS.forEach(function (term) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "suggestion-btn";
        b.textContent = term;
        b.addEventListener("click", function () {
          input.value = term;
          renderSearch(term);
          input.focus();
        });
        box.appendChild(b);
      });
      return box;
    }

    function renderSearch(rawQuery) {
      const query = rawQuery.trim();
      const index = Array.isArray(window.ANONMAIL_SEARCH_INDEX)
        ? window.ANONMAIL_SEARCH_INDEX
        : [];
      resultsWrap.innerHTML = "";

      if (!query) {
        statusEl.textContent =
          "Enter a topic, CLI flag, or error message. Suggested starting terms:";
        resultsWrap.appendChild(buildSuggestions());
        return;
      }

      const tokens = query.toLowerCase().split(/\s+/).filter(Boolean);
      const matches = index
        .map(function (entry) {
          const hay = (
            entry.page +
            " " +
            entry.title +
            " " +
            entry.snippet +
            " " +
            entry.keywords
          ).toLowerCase();
          let score = 0;
          for (let i = 0; i < tokens.length; i++) {
            const tok = tokens[i];
            if (!hay.includes(tok)) return null;
            if (entry.title.toLowerCase().includes(tok)) score += 4;
            if (entry.keywords.toLowerCase().includes(tok)) score += 2;
            score += 1;
          }
          return { entry: entry, score: score };
        })
        .filter(Boolean)
        .sort(function (a, b) {
          return b.score - a.score;
        });

      if (matches.length === 0) {
        statusEl.textContent =
          'No documentation sections matched "' +
          query +
          '". Try one of these terms:';
        resultsWrap.appendChild(buildSuggestions());
        return;
      }

      statusEl.textContent =
        matches.length === 1
          ? '1 matching section for "' + query + '".'
          : matches.length + ' matching sections for "' + query + '".';

      const ul = document.createElement("ul");
      ul.className = "search-result-list";
      matches.slice(0, 12).forEach(function (item) {
        const li = document.createElement("li");
        const a = document.createElement("a");
        a.className = "search-result-link";
        a.href = item.entry.href;

        const pageSpan = document.createElement("span");
        pageSpan.className = "search-result-page";
        pageSpan.textContent = item.entry.page;

        const titleSpan = document.createElement("span");
        titleSpan.className = "search-result-title";
        titleSpan.textContent = item.entry.title;

        const snipSpan = document.createElement("span");
        snipSpan.className = "search-result-snippet";
        snipSpan.textContent = item.entry.snippet;

        a.appendChild(pageSpan);
        a.appendChild(titleSpan);
        a.appendChild(snipSpan);
        a.addEventListener("click", function () {
          closeSearch();
        });
        li.appendChild(a);
        ul.appendChild(li);
      });
      resultsWrap.appendChild(ul);
    }

    renderSearch("");
  }

  /* 5. Copy Buttons for Every Code Block */
  function initCopyButtons() {
    const buttons = document.querySelectorAll(".copy-btn");
    buttons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        const block = btn.closest(".code-block");
        const codeEl = block ? block.querySelector("pre code") : null;
        if (!codeEl) return;
        const text = codeEl.textContent || "";

        function markCopied() {
          const orig = btn.dataset.origLabel || "Copy";
          btn.dataset.origLabel = orig;
          btn.textContent = "Copied";
          announce("Code snippet copied to clipboard.");
          window.setTimeout(function () {
            btn.textContent = orig;
          }, 2000);
        }

        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          navigator.clipboard.writeText(text).then(markCopied, function () {
            fallbackCopy(text, markCopied);
          });
        } else {
          fallbackCopy(text, markCopied);
        }
      });
    });
  }

  function fallbackCopy(text, onSuccess) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      onSuccess();
    } catch (_) {}
    document.body.removeChild(ta);
  }

  /* 6. Sticky Right TOC Active Section Tracker */
  function initTocTracker() {
    const tocLinks = Array.from(document.querySelectorAll(".toc-rail .toc-link"));
    if (tocLinks.length === 0) return;

    const sections = tocLinks
      .map(function (link) {
        const id = (link.getAttribute("href") || "").replace(/^#/, "");
        const el = id ? document.getElementById(id) : null;
        return el ? { id: id, el: el, link: link } : null;
      })
      .filter(Boolean);

    if (sections.length === 0) return;

    function setActive(id) {
      sections.forEach(function (s) {
        const match = s.id === id;
        s.link.classList.toggle("is-active", match);
        if (match) {
          s.link.setAttribute("aria-current", "location");
        } else {
          s.link.removeAttribute("aria-current");
        }
      });
    }

    setActive(sections[0].id);

    if (typeof window.IntersectionObserver !== "function") return;

    const observer = new window.IntersectionObserver(
      function (entries) {
        const visible = entries.filter(function (en) {
          return en.isIntersecting;
        });
        if (visible.length > 0) {
          setActive(visible[0].target.id);
        }
      },
      { rootMargin: "-15% 0px -65% 0px", threshold: 0 }
    );

    sections.forEach(function (s) {
      observer.observe(s.el);
    });
  }

  /* 7. Interactive 4-Step NMEP/1 Protocol Simulator (index.html) */
  function xorHex(hexA, hexB) {
    const cleanA = hexA.replace(/\s+/g, "");
    const cleanB = hexB.replace(/\s+/g, "");
    const len = Math.min(cleanA.length, cleanB.length);
    let out = "";
    for (let i = 0; i < len; i += 2) {
      const a = parseInt(cleanA.slice(i, i + 2), 16);
      const b = parseInt(cleanB.slice(i, i + 2), 16);
      const x = (a ^ b).toString(16).padStart(2, "0");
      out += x;
      if (i + 2 < len && ((i / 2 + 1) % 2 === 0)) out += " ";
    }
    return out;
  }

  function initSimulator() {
    const root = document.getElementById("nmep-simulator");
    if (!root) return;

    const state = {
      mode: "real", // "real" | "chaff"
      poison: false,
      step: 0, // 0..3
      forged: false
    };

    const modeRealBtn = document.getElementById("sim-mode-real");
    const modeChaffBtn = document.getElementById("sim-mode-chaff");
    const poisonBox = document.getElementById("sim-poison");
    const stepTabs = Array.from(root.querySelectorAll(".sim-step-tab"));
    const prevBtn = document.getElementById("sim-prev-btn");
    const nextBtn = document.getElementById("sim-next-btn");
    const stageEl = document.getElementById("sim-stage-content");

    // Deterministic cryptographic-length hex samples for real bitwise XOR math
    const REAL_PURB_HEAD = "9f42 c81a 7e05 31d4 a06b 19f3 5c8e 24b7";
    const REAL_SHARE_P0 = "4b19 82e4 63a1 0fd2 e841 7c30 91b5 6a08";
    const REAL_SHARE_P1 = xorHex(REAL_PURB_HEAD, REAL_SHARE_P0);

    const CHAFF_ZERO = "0000 0000 0000 0000 0000 0000 0000 0000";
    const CHAFF_SHARE_P0 = "7d30 5a91 c422 8e6f 10b8 4f93 22da 71c5";
    const CHAFF_SHARE_P1 = xorHex(CHAFF_ZERO, CHAFF_SHARE_P0);

    const PIR_R0_REAL = "21a7 4e88 9c03 f150 6b2d 84a9 13e7 50c1";
    const PIR_R1_REAL = xorHex(REAL_PURB_HEAD, PIR_R0_REAL);
    const PIR_R0_CHAFF = "8a14 3c72 e901 44bf d208 61c7 3f52 9e10";
    const PIR_R1_CHAFF = xorHex("e39b 7120 4a6c 8819 52f0 3d81 74ab c60e", PIR_R0_CHAFF);

    const FORGED_PURB_HEAD = "c318 7f04 b92e 60a1 4d55 e182 9a37 08fc";

    function render() {
      if (modeRealBtn) modeRealBtn.setAttribute("aria-pressed", String(state.mode === "real"));
      if (modeChaffBtn) modeChaffBtn.setAttribute("aria-pressed", String(state.mode === "chaff"));
      if (poisonBox) poisonBox.checked = state.poison;

      stepTabs.forEach(function (tab, idx) {
        tab.setAttribute("aria-selected", String(idx === state.step));
      });
      if (prevBtn) prevBtn.disabled = state.step === 0;
      if (nextBtn) nextBtn.disabled = state.step === 3;

      const isReal = state.mode === "real";
      const slotIdx = isReal ? 742 : 319;
      const share0 = isReal ? REAL_SHARE_P0 : CHAFF_SHARE_P0;
      const share1 = isReal ? REAL_SHARE_P1 : CHAFF_SHARE_P1;
      const combined = xorHex(share0, share1);

      let html = "";

      if (state.step === 0) {
        const badgeClass = isReal ? "status-pass" : "";
        const badgeText = isReal ? "[REAL WRITE: 4608 B FRAME]" : "[IDLE CHAFF: 4608 B FRAME]";
        html =
          '<div class="sim-stage-head">' +
          '<h3 class="sim-stage-title">Step 1: VDPF Blind Write (10% into Epoch #4108)</h3>' +
          '<span class="status-token ' + badgeClass + '">' + badgeText + "</span>" +
          "</div>" +
          "<p>" +
          (isReal
            ? "Your local daemon encrypts the message into a 4096-byte PURB for secret slot alpha = " +
              slotIdx +
              ", splits it into two BLAKE3 VDPF keys (k0 and k1), and sends one 4608-byte Noise frame to Peer 0 and one to Peer 1. Every other slot x != " +
              slotIdx +
              " expands to identical masks on both peers and cancels to zero."
            : "Your outbox is empty, so the daemon calls VdpfKey::generate_chaff targeting beta = 0^4096 at a random index alpha = " +
              slotIdx +
              ". Both peers receive freshly randomized 4608-byte Noise frames indistinguishable from a real email write.") +
          "</p>" +
          '<div class="sim-hex-grid">' +
          '<div class="sim-hex-row"><div class="sim-hex-label">Peer 0 delta at slot ' + slotIdx + ' (first 16 B)</div><div class="sim-hex-val">' + share0 + "</div></div>" +
          '<div class="sim-hex-row"><div class="sim-hex-label">Peer 1 delta at slot ' + slotIdx + ' (first 16 B)</div><div class="sim-hex-val">' + share1 + "</div></div>" +
          '<div class="sim-hex-row"><div class="sim-hex-label">Combined XOR delta (Peer 0 XOR Peer 1 at slot ' + slotIdx + ')</div><div class="sim-hex-val">' + combined + "</div></div>" +
          '<div class="sim-hex-row"><div class="sim-hex-label">Wire observer sees on link</div><div class="sim-hex-val">2 x 4608 B Noise frames (identical for real mail and idle chaff)</div></div>' +
          "</div>" +
          (state.poison
            ? '<p class="callout callout-warn"><strong>Poisoning enabled:</strong> A Byzantine client alters correction words so two slots receive non-zero deltas. Neither Peer 0 nor Peer 1 can tell alone yet; the 60% epoch seal catches this in Step 2.</p>'
            : "");
      } else if (state.step === 1) {
        const pi0 = "6e4a 91c0 3b72 d814 55fe 09a2 7c11 b4e8";
        const pi1 = state.poison ? "a91f 04d2 77c8 12b0 8e34 551c f092 31ab" : pi0;
        const badgeClass = state.poison ? "status-alert" : "status-pass";
        const badgeText = state.poison ? "[VERIFY_CS MISMATCH: DISCARDED]" : "[SEALED: ~7.99 BITS/BYTE]";
        html =
          '<div class="sim-stage-head">' +
          '<h3 class="sim-stage-title">Step 2: 60% Epoch Seal and verify_cs Anti-Poisoning</h3>' +
          '<span class="status-token ' + badgeClass + '">' + badgeText + "</span>" +
          "</div>" +
          "<p>" +
          (state.poison
            ? "At 60% of the epoch, Peer 0 and Peer 1 run a 2-phase commit-then-reveal exchange over their isolated Noise-KK channel, comparing 512-bit t_bit-bound verify_cs proofs (pi_0 vs pi_1). Because the malicious key touched multiple slots, pi_0 != pi_1. Both peers drop the poisoned write before XORing into the mlock()ed epoch accumulator, leaving honest mail untouched."
            : "At 60% of the epoch, Peer 0 and Peer 1 run a 2-phase commit-then-reveal exchange over their isolated Noise-KK channel, comparing (pi, cw_digest) for every submitted write without learning slot alpha. Because pi_0 == pi_1, valid deltas XOR into A^(0) and A^(1), peers combine SealedSlab = A^(0) XOR A^(1) with a baseline cover mask, and empty slots receive deterministic seed_0 || seed_1 CSPRNG fill before transactional SealFinalizeAck.") +
          "</p>" +
          '<div class="sim-hex-grid">' +
          '<div class="sim-hex-row"><div class="sim-hex-label">Peer 0 verify_cs digest pi_0</div><div class="sim-hex-val">' + pi0 + "</div></div>" +
          '<div class="sim-hex-row"><div class="sim-hex-label">Peer 1 verify_cs digest pi_1</div><div class="sim-hex-val">' + pi1 + "</div></div>" +
          '<div class="sim-hex-row"><div class="sim-hex-label">Accumulator outcome</div><div class="sim-hex-val">' +
          (state.poison
            ? "REJECTED: write_id dropped and zeroized before slab merge"
            : isReal
              ? "ACCEPTED: slot 742 stores 4096 B PURB; 1023 empty slots filled with CSPRNG noise"
              : "ACCEPTED: zero-vector chaff adds 0^4096; empty slots filled with CSPRNG noise") +
          "</div></div>" +
          '<div class="sim-hex-row"><div class="sim-hex-label">Volatile RAM state</div><div class="sim-hex-val">LockedEpochSlab (4 MiB, libc::mlock active, zero disk writes)</div></div>' +
          "</div>";
      } else if (state.step === 2) {
        const r0 = isReal ? PIR_R0_REAL : PIR_R0_CHAFF;
        const r1 = isReal ? PIR_R1_REAL : PIR_R1_CHAFF;
        const recovered = xorHex(r0, r1);
        const mask0 = "b409 3e12 7a5c d081 ... (128 B uniform random)";
        const mask1 = "b409 3e12 7a5d d081 ... (identical except bit " + slotIdx + " flipped)";
        html =
          '<div class="sim-stage-head">' +
          '<h3 class="sim-stage-title">Step 3: 2-Server XOR-PIR Read (Next Epoch Tick)</h3>' +
          '<span class="status-token status-pass">[1024 B REQ / 16896 B RESP]</span>' +
          "</div>" +
          "<p>" +
          "At the start of Epoch #4109, the recipient derives their expected rendezvous slot from the 64-level GGM post-quantum ratchet, flips a coin for all 1024 bits to build mask q0, flips only target bit " +
          slotIdx +
          " to build q1 = q0 XOR e_alpha, and sends a constant schedule of DEFAULT_PIR_BATCHES_PER_EPOCH = 2 batches (4 masks each) inside pir_req_frame_bytes(d) = 1024 B frames. Each peer XORs every selected 4096-byte row in constant time and returns a 16896-byte frame." +
          "</p>" +
          '<div class="sim-hex-grid">' +
          '<div class="sim-hex-row"><div class="sim-hex-label">Query mask q0 sent to Peer 0</div><div class="sim-hex-val">' + mask0 + "</div></div>" +
          '<div class="sim-hex-row"><div class="sim-hex-label">Query mask q1 sent to Peer 1</div><div class="sim-hex-val">' + mask1 + "</div></div>" +
          '<div class="sim-hex-row"><div class="sim-hex-label">Peer 0 XOR response R0 (first 16 B)</div><div class="sim-hex-val">' + r0 + "</div></div>" +
          '<div class="sim-hex-row"><div class="sim-hex-label">Peer 1 XOR response R1 (first 16 B)</div><div class="sim-hex-val">' + r1 + "</div></div>" +
          '<div class="sim-hex-row"><div class="sim-hex-label">Client recovery: R0 XOR R1</div><div class="sim-hex-val">' +
          (state.poison
            ? "e39b 7120 4a6c 8819 52f0 3d81 74ab c60e (CSPRNG empty fill; poisoned write was discarded)"
            : recovered + (isReal ? " (matches original PURB byte-for-byte)" : " (CSPRNG fill; no mail queued)")) +
          "</div></div>" +
          '<div class="sim-hex-row"><div class="sim-hex-label">Information leaked to a single peer</div><div class="sim-hex-val">I(alpha; q_b) = 0 bits (information-theoretic privacy)</div></div>' +
          "</div>";
      } else {
        const forgedLine = state.forged
          ? '<div class="sim-hex-row"><div class="sim-hex-label">Recipient locally forged PURB (forge_incoming_purb_as_recipient)</div><div class="sim-hex-val">' +
            FORGED_PURB_HEAD +
            " -> AEAD PASS, dv_mac PASS under identical dv_mac_key_e</div></div>"
          : '<div class="sim-hex-row"><div class="sim-hex-label">Offline forgery test</div><div class="sim-hex-val">Click "Forge Identical PURB Locally" below to generate a valid recipient-created transcript.</div></div>';
        html =
          '<div class="sim-stage-head">' +
          '<h3 class="sim-stage-title">Step 4: Decrypt, Verify dv_mac, and Offline Authorship Deniability</h3>' +
          '<span class="status-token status-pass">' +
          (isReal && !state.poison ? "[AEAD + DV_MAC PASS]" : "[NO MESSAGE: SILENT DISCARD]") +
          "</span>" +
          "</div>" +
          "<p>" +
          (isReal && !state.poison
            ? "The recipient opens the 4096-byte PURB with XChaCha20-Poly1305 key purb_key_e (binding version 0x02 and epoch AAD) and verifies the 32-byte symmetric BLAKE3 tag dv_mac under dv_mac_key_e, then commits the decrypted mail into the active partition of their fixed-size permuted-pool DeniableVault. Because no asymmetric signature exists, the recipient holds the exact same symmetric MAC key and can call non-mutating forge_incoming_purb_as_recipient(&self, ...) offline."
            : "The recovered slot contains CSPRNG noise rather than a valid AEAD ciphertext for purb_key_e, so open_purb_chunk silently ignores it without revealing whether a message existed. Even when a real message arrives, offline authorship remains deniable because dv_mac is symmetric.") +
          "</p>" +
          '<div class="sim-hex-grid">' +
          '<div class="sim-hex-row"><div class="sim-hex-label">Shared epoch MAC key dv_mac_key_e</div><div class="sim-hex-val">Known equally to Sender and Recipient (derived from X25519 + ML-KEM-768)</div></div>' +
          forgedLine +
          "</div>" +
          '<div class="action-row" style="margin: 0.75rem 0 0;">' +
          '<button type="button" class="btn btn-primary" id="sim-forge-btn">' +
          (state.forged ? "Forged PURB Verified (PASS)" : "Forge Identical PURB Locally") +
          "</button>" +
          "</div>";
      }

      stageEl.innerHTML = html;

      const forgeBtn = document.getElementById("sim-forge-btn");
      if (forgeBtn) {
        forgeBtn.addEventListener("click", function () {
          state.forged = true;
          render();
          announce("Recipient locally forged PURB verified with identical dv_mac_key_e.");
        });
      }
    }

    if (modeRealBtn) {
      modeRealBtn.addEventListener("click", function () {
        state.mode = "real";
        state.forged = false;
        render();
        announce("Simulator set to Compose Real Email mode.");
      });
    }
    if (modeChaffBtn) {
      modeChaffBtn.addEventListener("click", function () {
        state.mode = "chaff";
        state.forged = false;
        render();
        announce("Simulator set to Idle Chaff Tick mode.");
      });
    }
    if (poisonBox) {
      poisonBox.addEventListener("change", function () {
        state.poison = poisonBox.checked;
        render();
        announce(
          state.poison
            ? "Simulated poisoned share enabled."
            : "Simulated poisoned share disabled."
        );
      });
    }
    stepTabs.forEach(function (tab, idx) {
      tab.addEventListener("click", function () {
        state.step = idx;
        render();
      });
      tab.addEventListener("keydown", function (e) {
        if (e.key === "ArrowRight" || e.key === "ArrowDown") {
          e.preventDefault();
          state.step = (idx + 1) % stepTabs.length;
          render();
          stepTabs[state.step].focus();
        } else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
          e.preventDefault();
          state.step = (idx - 1 + stepTabs.length) % stepTabs.length;
          render();
          stepTabs[state.step].focus();
        } else if (e.key === "Home") {
          e.preventDefault();
          state.step = 0;
          render();
          stepTabs[0].focus();
        } else if (e.key === "End") {
          e.preventDefault();
          state.step = stepTabs.length - 1;
          render();
          stepTabs[state.step].focus();
        }
      });
    });
    if (prevBtn) {
      prevBtn.addEventListener("click", function () {
        if (state.step > 0) {
          state.step -= 1;
          render();
        }
      });
    }
    if (nextBtn) {
      nextBtn.addEventListener("click", function () {
        if (state.step < 3) {
          state.step += 1;
          render();
        }
      });
    }

    render();
  }

  /* 8. Interactive Threat Scenario Selector (security-and-troubleshooting.html) */
  function initThreatSelector() {
    const root = document.getElementById("threat-selector");
    if (!root) return;

    const scenarios = {
      subpoena: {
        title: "Relay Subpoena (Single Quorum Peer Seized)",
        verdict: "[PROTECTED]",
        verdictClass: "status-pass",
        summary:
          "An agency compels one Quorum Peer operator to dump live volatile RAM, capture network sockets, and hand over all stored files.",
        protected: [
          "Zero account directory, user list, or DNS MX mapping exists on the relay.",
          "Zero message ciphertexts touch disk; slabs sit in mlock()ed volatile RAM and expire after 32 epochs.",
          "VDPF share k_b reveals zero bits about slot alpha or whether the client sent real mail or zero-vector chaff.",
          "2-server XOR-PIR query mask q_b is uniformly random, revealing zero bits about which slot the recipient read (I(alpha; q_b) = 0).",
          "Sealed RAM slabs maintain ~7.99 bits/byte entropy after coordinated CSPRNG fill of empty slots."
        ],
        exposed: [
          "The seized relay sees the transport IP address of clients that connected directly without a Tor SOCKS5 proxy.",
          "Coarse daemon online and offline connection timestamps remain visible to that peer."
        ],
        mitigation:
          "Deploy Peer 0 and Peer 1 under independent operators in distinct jurisdictions, pass --quorum-pair for each remote pair, and route daemon traffic through --socks5 127.0.0.1:9050."
      },
      wiretap: {
        title: "ISP or Global Passive Wiretap",
        verdict: "[PROTECTED WHILE ONLINE]",
        verdictClass: "status-pass",
        summary:
          "A network observer records packet timings, byte lengths, and stream frequencies on links entering and leaving a client daemon or relay host.",
        protected: [
          "Every epoch tick sends a constant schedule (default B = 2 PIR batches) of fixed-size frames: 4608 B write, 256 B ack, pir_req_frame_bytes(d) = 1024 B PIR batch request, and 16896 B PIR response (81,408 B inner / 82,608 B total TCP wire per epoch).",
          "Active mail sending and idle ticks produce identical byte counts and steady 30-second cadence (2.75 KB/s at B = 2, or 1.55 KB/s at B = 1), independent of contact count.",
          "Raw TCP wire transport uses a pinned 80-byte-each-way Noise-NK handshake (160 B total) with zero TLS certificates or SNI headers.",
          "Message payloads sit inside 4096-byte XChaCha20-Poly1305 PURBs padded with OS CSPRNG bytes."
        ],
        exposed: [
          "Starting or stopping the local daemon reveals coarse process uptime windows.",
          "When using Clearnet HTTP tunneling (/nmep/v1/quorum) behind a public HTTPS proxy, the TLS SNI hostname of the gateway is visible on the wire unless routed over Tor."
        ],
        mitigation:
          "Keep your daemon running continuously on an always-on host (such as a home server or VPS) and pair it with --socks5 127.0.0.1:9050 when hiding destination IPs or hostnames matters."
      },
      border: {
        title: "Compelled Border Laptop Search",
        verdict: "[PLAUSIBLY DENIABLE WITH CAVEATS]",
        verdictClass: "status-pass",
        summary:
          "An inspector seizes your laptop at a border crossing, images the disk, and compels you to provide a passphrase for your AnonMail vault file.",
        protected: [
          "The vault file has fixed size (8 MiB + 64 B at N = 1024, 0o600 permissions) initialized with OS CSPRNG noise (7.999976 bits/byte measured Shannon entropy) and zero cleartext headers or magic bytes.",
          "Supplying the Outer passphrase opens a complete, functional decoy partition while open() runs both 128 MiB Argon2id derivations unconditionally (~328 ms vs ~332 ms on Apple M4) and displays a partition-neutral Unlocked Vault status with zero UI hints of a second partition.",
          "Both partitions share a single 2N-block pool indexed through secret per-partition keyed Feistel permutations with cover-block re-encryption, per-message ephemeral msg_key, and suppressed burn_after_read preview snippets.",
          "Because messages carry symmetric dv_mac tags instead of PGP signatures, even decrypted correspondence cannot serve as third-party offline cryptographic proof of sender authorship."
        ],
        exposed: [
          "Copy-on-write filesystems (APFS local Time Machine snapshots, ZFS snapshots, Btrfs CoW) and SSD FTL wear-leveling can retain older copies of overwritten blocks.",
          "Multi-snapshot differential forensics: capturing two forensic disk images across time can still reveal that encrypted vault blocks changed between snapshots even if visible Outer mail did not change.",
          "An unlocked desktop app exposes active keys in live RAM."
        ],
        mitigation:
          "Lock or quit AnonMail before transit, supply passphrases via hidden TTY prompts or 0o600 files (never raw CLI arguments), disable local filesystem snapshots on the vault directory, and maintain plausible Outer partition activity."
      },
      poisoner: {
        title: "Byzantine Slab-Poisoning Client",
        verdict: "[REJECTED AT EPOCH SEAL]",
        verdictClass: "status-pass",
        summary:
          "A malicious sender submits malformed DPF keys attempting to corrupt multiple slots simultaneously and deny service to honest users in the same epoch.",
        protected: [
          "Every VDPF key includes a 512-bit (64-byte) t_bit-bound verification seed verify_cs with canonical control-bit checks and Wagner generalized birthday soundness >= 2^128.",
          "At 60% through each epoch, Peer 0 and Peer 1 evaluate all 1024 leaves and run a mutually authenticated Noise-KK 2-phase commit-then-reveal seal comparing (pi_0, cw_digest_0) against (pi_1, cw_digest_1) per write_id.",
          "Any multi-slot tampering causes pi_0 != pi_1 with overwhelming probability, and both peers discard and zeroize the bad write before merging into the epoch accumulator.",
          "Honest single-slot writes still verify cleanly without disclosing their target slot index, and a single malicious peer cannot selectively isolate individual writes."
        ],
        exposed: [
          "A Byzantine client can still consume relay CPU evaluation time (~4.431 ms fresh mlock slab / ~4.245 ms reused per d=10 write on Apple M4) or submit many honest single-slot writes to raise slot collision probability, because v0.2.0 does not yet include anonymous VOPRF rate-limiting tokens."
        ],
        mitigation:
          "Monitor relay CPU load, apply network-level rate limits at your reverse proxy or firewall, and stripe traffic across multiple Quorum Pairs."
      },
      collusion: {
        title: "Active 2-of-2 Quorum Pair Collusion",
        verdict: "[PARTIAL EXPOSURE]",
        verdictClass: "status-alert",
        summary:
          "Both Peer 0 and Peer 1 inside the same Quorum Pair actively conspire in real time, sharing raw VDPF write keys and XOR-PIR query masks during the epoch.",
        protected: [
          "Post-quantum PURB confidentiality remains intact: colluding peers still cannot decrypt X25519 + ML-KEM-768 ratcheted payloads or forge dv_mac tags.",
          "Per-epoch slot hopping prevents colluding peers from linking slot coordinates at epoch t to epoch t + 1.",
          "Configuring k >= 2 independent Quorum Pairs activates N-of-N XOR secret sharing across pairs, so any k - 1 colluding pairs recover only uniform random shares."
        ],
        exposed: [
          "Colluding peers can XOR k0 and k1 to see which client circuit wrote to ephemeral slot alpha (and distinguish real writes from zero-vector chaff).",
          "Colluding peers can XOR q0 and q1 to see which client circuit polled slot alpha in the same epoch, correlating sender and recipient transport circuits for that pair."
        ],
        mitigation:
          "Never rely on the single-command embedded local quorum when the gateway host itself is untrusted. Configure multiple independent remote --quorum-pair relays across separate jurisdictions and route client connections over Tor (--socks5 127.0.0.1:9050)."
      },
      malware: {
        title: "Workstation Kernel Malware or Memory Scraper",
        verdict: "[OUTSIDE PROTOCOL BOUNDARY]",
        verdictClass: "status-alert",
        summary:
          "An attacker achieves root/kernel execution, attaches a debugger, or installs a hardware keylogger on your local computer while the Inner vault is unlocked.",
        protected: [
          "Historical consumed epochs older than the bounded 32-epoch receive window were erased with zeroize and cannot be derived from current ratchet state alone (forward secrecy)."
        ],
        exposed: [
          "No network or storage protocol can hide plaintext currently displayed on screen, typed at the keyboard, or held in unlocked process memory on a compromised endpoint.",
          "The attacker can read active vault keys, passphrases, and newly decrypted inbox messages."
        ],
        mitigation:
          "Treat endpoint security as a prerequisite: keep OS security updates current, isolate high-risk workflows on dedicated clean hardware or hardened live environments, and close the vault whenever idle."
      }
    };

    const buttons = Array.from(root.querySelectorAll(".threat-btn"));
    const panel = document.getElementById("threat-detail-panel");

    function renderScenario(key) {
      const sc = scenarios[key] || scenarios.subpoena;
      buttons.forEach(function (btn) {
        const active = btn.getAttribute("data-scenario") === key;
        btn.setAttribute("aria-selected", String(active));
      });

      const protItems = sc.protected
        .map(function (item) {
          return "<li>" + item + "</li>";
        })
        .join("");
      const expItems = sc.exposed
        .map(function (item) {
          return "<li>" + item + "</li>";
        })
        .join("");

      panel.innerHTML =
        '<div class="sim-stage-head">' +
        '<h3 class="sim-stage-title">' + sc.title + "</h3>" +
        '<span class="status-token ' + sc.verdictClass + '">' + sc.verdict + "</span>" +
        "</div>" +
        "<p>" + sc.summary + "</p>" +
        '<div class="threat-columns">' +
        '<div class="threat-box threat-box-pass"><h4>Protected Guarantees</h4><ul>' +
        protItems +
        "</ul></div>" +
        '<div class="threat-box threat-box-alert"><h4>Exposed or Residual Risks</h4><ul>' +
        expItems +
        "</ul></div>" +
        "</div>" +
        '<div class="callout"><div class="callout-title">Operational Mitigation</div><p>' +
        sc.mitigation +
        "</p></div>";
    }

    buttons.forEach(function (btn, idx) {
      btn.addEventListener("click", function () {
        const key = btn.getAttribute("data-scenario");
        if (key) {
          renderScenario(key);
          announce("Selected threat scenario: " + btn.textContent.trim());
        }
      });
      btn.addEventListener("keydown", function (e) {
        let nextIdx = -1;
        if (e.key === "ArrowRight" || e.key === "ArrowDown") {
          nextIdx = (idx + 1) % buttons.length;
        } else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
          nextIdx = (idx - 1 + buttons.length) % buttons.length;
        } else if (e.key === "Home") {
          nextIdx = 0;
        } else if (e.key === "End") {
          nextIdx = buttons.length - 1;
        }
        if (nextIdx >= 0) {
          e.preventDefault();
          const key = buttons[nextIdx].getAttribute("data-scenario");
          if (key) {
            renderScenario(key);
            buttons[nextIdx].focus();
            announce("Selected threat scenario: " + buttons[nextIdx].textContent.trim());
          }
        }
      });
    });

    renderScenario("subpoena");
  }

  document.addEventListener("DOMContentLoaded", function () {
    initTheme();
    initLens();
    initMobileDrawer();
    initSearch();
    initCopyButtons();
    initTocTracker();
    initSimulator();
    initThreatSelector();
  });
})();
