(() => {
  const STORAGE_KEY_AUTO_SCAN = "autoScanEnabled";
  const DEBOUNCE_MS = 500;

  let autoScanEnabled = true;
  let debounceTimer = null;

  function sanitizeHeaderVal(val) {
    return String(val || "").replace(/[\r\n]+/g, " ").trim();
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function hashKey(str) {
    let h = 2166136261;
    for (let i = 0; i < str.length; i += 1) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0).toString(36);
  }

  function collectLinks(root) {
    if (!root) return [];
    const seen = new Set();
    const out = [];
    root.querySelectorAll("a[href]").forEach((a) => {
      const href = a.getAttribute("href") || "";
      if (!href || href.startsWith("javascript:") || href.startsWith("#")) return;
      const text = (a.textContent || "").trim();
      const key = `${href}|${text}`;
      if (seen.has(key)) return;
      seen.add(key);
      out.push({ href, text });
    });
    return out;
  }

  function buildRfc822Eml(extracted) {
    const subject = sanitizeHeaderVal(extracted.subject) || "(No Subject)";
    let fromHeader = "Unknown Sender <unknown@example.invalid>";
    if (extracted.fromEmail) {
      const cleanEmail = sanitizeHeaderVal(extracted.fromEmail);
      const cleanName = sanitizeHeaderVal(extracted.fromName).replace(/"/g, "");
      fromHeader = cleanName ? `"${cleanName}" <${cleanEmail}>` : cleanEmail;
    } else if (extracted.fromName) {
      fromHeader = sanitizeHeaderVal(extracted.fromName);
    }

    let htmlContent = extracted.bodyHtml || "";
    if (!htmlContent.trim()) {
      const textHtml = escapeHtml(extracted.bodyText || "").replace(/\n/g, "<br/>");
      const linksHtml = (extracted.links || [])
        .slice(0, 40)
        .map((l) => `<p><a href="${escapeHtml(l.href)}">${escapeHtml(l.text || l.href)}</a></p>`)
        .join("\n");
      htmlContent = `<div>${textHtml}</div>\n${linksHtml}`;
    }

    return [
      `From: ${fromHeader}`,
      `Subject: ${subject}`,
      `MIME-Version: 1.0`,
      `Content-Type: text/html; charset="utf-8"`,
      ``,
      `<!DOCTYPE html><html><body>${htmlContent}</body></html>`,
    ].join("\r\n");
  }

  function detectOpenedEmails() {
    const host = window.location.hostname.toLowerCase();
    const targets = [];

    if (host.includes("mail.google.com")) {
      const subjectEl = document.querySelector("h2.hP");
      const subject = subjectEl ? subjectEl.textContent.trim() : document.title;
      const bodyNodes = document.querySelectorAll("div.a3s.aiL, div.a3s");

      bodyNodes.forEach((bodyEl) => {
        if (!bodyEl) return;
        const hasText = Boolean(bodyEl.innerText && bodyEl.innerText.trim());
        const hasImg = Boolean(bodyEl.querySelector("img"));
        if (!hasText && !hasImg) return;
        if (bodyEl.closest(".aegis-banner")) return;

        const messageCard = bodyEl.closest("div.adn, div.gs, div[role='listitem']") || document;
        const senderEl =
          messageCard.querySelector("span.gD[email]") ||
          messageCard.querySelector("span[email]") ||
          document.querySelector("span.gD[email]") ||
          document.querySelector("span[email]");

        targets.push({
          bodyEl,
          messageCard,
          subject,
          fromEmail: senderEl ? senderEl.getAttribute("email") || "" : "",
          fromName: senderEl
            ? senderEl.getAttribute("name") || senderEl.textContent.trim()
            : "",
          bodyHtml: bodyEl.innerHTML || "",
          bodyText: bodyEl.innerText || "",
          links: collectLinks(bodyEl),
        });
      });
    } else if (
      host.includes("outlook.live.com") ||
      host.includes("outlook.office.com") ||
      host.includes("outlook.cloud.microsoft")
    ) {
      const subjectEl =
        document.querySelector('[role="heading"][aria-level="2"]') ||
        document.querySelector('[data-testid="SubjectLine"]');
      const senderEl =
        document.querySelector('[data-testid="SenderPersona"]') ||
        document.querySelector('span[title*="@"]');
      const bodyNodes = document.querySelectorAll(
        '[aria-label="Message body"], [role="document"]'
      );

      const rawTitle = senderEl ? senderEl.getAttribute("title") || "" : "";
      const emailMatch = rawTitle.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
      const subject = subjectEl ? subjectEl.textContent.trim() : document.title;

      bodyNodes.forEach((bodyEl) => {
        if (!bodyEl) return;
        const hasText = Boolean(bodyEl.innerText && bodyEl.innerText.trim());
        const hasImg = Boolean(bodyEl.querySelector("img"));
        if (!hasText && !hasImg) return;
        if (bodyEl.closest(".aegis-banner")) return;
        targets.push({
          bodyEl,
          messageCard: bodyEl,
          subject,
          fromEmail: emailMatch ? emailMatch[0] : "",
          fromName: senderEl ? senderEl.textContent.trim() : "",
          bodyHtml: bodyEl.innerHTML || "",
          bodyText: bodyEl.innerText || "",
          links: collectLinks(bodyEl),
        });
      });
    }

    return targets;
  }

  function createShieldSvg() {
    const img = document.createElement("img");
    img.src = chrome.runtime.getURL("icons/aegis_logo.jpeg");
    img.alt = "Aegis";
    img.className = "aegis-logo-img";
    return img;
  }

  function insertBannerAbove(bodyEl, bannerEl) {
    const parent = bodyEl.parentElement;
    if (!parent) return;
    const prev = bodyEl.previousElementSibling;
    if (prev && prev.classList && prev.classList.contains("aegis-banner")) {
      prev.remove();
    }
    parent.insertBefore(bannerEl, bodyEl);
  }

  function renderScanningBanner(bodyEl) {
    const banner = document.createElement("div");
    banner.className = "aegis-banner";
    banner.setAttribute("data-aegis-banner", "true");

    const row = document.createElement("div");
    row.className = "aegis-banner-row";

    const left = document.createElement("div");
    left.className = "aegis-banner-left";

    const brand = document.createElement("span");
    brand.className = "aegis-brand-tag";
    const iconWrap = document.createElement("span");
    iconWrap.className = "aegis-shield-icon";
    iconWrap.appendChild(createShieldSvg());
    brand.appendChild(iconWrap);
    brand.appendChild(document.createTextNode("AEGIS AUTO-SCAN"));

    const pill = document.createElement("span");
    pill.className = "aegis-score-pill is-scanning";
    pill.textContent = "SCANNING...";

    left.appendChild(brand);
    left.appendChild(pill);
    row.appendChild(left);
    banner.appendChild(row);

    insertBannerAbove(bodyEl, banner);
    return banner;
  }

  function renderResultBanner(banner, data, bodyEl) {
    banner.innerHTML = "";
    banner.setAttribute("data-aegis-ui", "true");

    const score = Number(data?.summary?.score ?? 0);
    const band = String(data?.summary?.risk_band || "Low").toUpperCase();
    const bandClass =
      band === "HIGH" ? "is-high" : band === "MEDIUM" ? "is-medium" : "is-low";
    const rules = Array.isArray(data?.rules) ? data.rules : [];
    const manipSpans = Array.isArray(data?.nlp?.spans)
      ? data.nlp.spans
      : Array.isArray(data?.manipulation_spans)
      ? data.manipulation_spans
      : [];

    const row = document.createElement("div");
    row.className = "aegis-banner-row";

    const left = document.createElement("div");
    left.className = "aegis-banner-left";

    const brand = document.createElement("span");
    brand.className = "aegis-brand-tag";
    const iconWrap = document.createElement("span");
    iconWrap.className = "aegis-shield-icon";
    iconWrap.appendChild(createShieldSvg());
    brand.appendChild(iconWrap);
    brand.appendChild(document.createTextNode("AEGIS AUTO-SCAN"));

    const pill = document.createElement("span");
    pill.className = `aegis-score-pill ${bandClass}`;
    pill.textContent = `${score}/100 · ${band} RISK`;

    left.appendChild(brand);
    left.appendChild(pill);

    const actions = document.createElement("div");
    actions.className = "aegis-banner-actions";

    if (bodyEl && manipSpans.length > 0) {
      let highlightsOn = bodyEl.getAttribute("data-aegis-highlights") !== "off";
      const hlBtn = document.createElement("button");
      hlBtn.type = "button";
      hlBtn.className = "aegis-btn-ghost";
      hlBtn.textContent = highlightsOn ? "Highlights: ON" : "Highlights: OFF";
      hlBtn.addEventListener("click", () => {
        highlightsOn = !highlightsOn;
        bodyEl.setAttribute("data-aegis-highlights", highlightsOn ? "on" : "off");
        hlBtn.textContent = highlightsOn ? "Highlights: ON" : "Highlights: OFF";
        if (!highlightsOn) hideManipTooltip();
      });
      actions.appendChild(hlBtn);
    }

    const flagsPanel = document.createElement("div");
    flagsPanel.className = "aegis-flags-panel aegis-hidden";

    if (rules.length > 0) {
      const flagsBtn = document.createElement("button");
      flagsBtn.type = "button";
      flagsBtn.className = "aegis-btn-ghost";
      flagsBtn.textContent = `Flags (${rules.length}) ▾`;
      flagsBtn.addEventListener("click", () => {
        const hidden = flagsPanel.classList.toggle("aegis-hidden");
        flagsBtn.textContent = hidden
          ? `Flags (${rules.length}) ▾`
          : `Flags (${rules.length}) ▴`;
      });
      actions.appendChild(flagsBtn);

      rules.forEach((rule) => {
        const item = document.createElement("div");
        item.className = "aegis-flag-item";

        const info = document.createElement("div");
        const cat = document.createElement("div");
        cat.className = "aegis-flag-cat";
        cat.textContent = rule.category || "Finding";

        const text = document.createElement("div");
        text.className = "aegis-flag-text";
        text.textContent = rule.simple_explanation || rule.forensic_detail || "";

        info.appendChild(cat);
        info.appendChild(text);

        const pts = document.createElement("span");
        pts.className = "aegis-flag-pts";
        pts.textContent = `+${rule.points || 0} pts`;

        item.appendChild(info);
        item.appendChild(pts);
        flagsPanel.appendChild(item);
      });
    }

    const forensicBtn = document.createElement("button");
    forensicBtn.type = "button";
    forensicBtn.className = "aegis-btn-forensic";
    forensicBtn.textContent = "Open Forensic View →";
    forensicBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: "OPEN_WORKBENCH" });
    });
    actions.appendChild(forensicBtn);

    row.appendChild(left);
    row.appendChild(actions);
    banner.appendChild(row);

    const explanation = document.createElement("div");
    explanation.className = "aegis-explanation";
    explanation.textContent =
      rules.length > 0 && rules[0]?.simple_explanation
        ? rules[0].simple_explanation
        : "No phishing indicators detected";
    banner.appendChild(explanation);

    if (rules.length > 0) {
      banner.appendChild(flagsPanel);
    }
  }

  function renderErrorBanner(banner, errorMsg) {
    banner.innerHTML = "";
    const row = document.createElement("div");
    row.className = "aegis-banner-row";

    const left = document.createElement("div");
    left.className = "aegis-banner-left";

    const brand = document.createElement("span");
    brand.className = "aegis-brand-tag";
    const iconWrap = document.createElement("span");
    iconWrap.className = "aegis-shield-icon";
    iconWrap.appendChild(createShieldSvg());
    brand.appendChild(iconWrap);
    brand.appendChild(document.createTextNode("AEGIS AUTO-SCAN"));

    const pill = document.createElement("span");
    pill.className = "aegis-score-pill is-medium";
    pill.textContent = "BACKEND OFFLINE";

    left.appendChild(brand);
    left.appendChild(pill);
    row.appendChild(left);
    banner.appendChild(row);

    const explanation = document.createElement("div");
    explanation.className = "aegis-explanation";
    explanation.textContent = `Could not reach Aegis backend (${errorMsg || "connection error"}).`;
    banner.appendChild(explanation);
  }

  /* ========================================================================
     FEATURE 1: Active Click-Interception ("Aegis Link Shield" Gate)
     ======================================================================== */
  function unwrapEmailUrl(rawUrl) {
    const str = String(rawUrl || "").trim();
    if (!str) return "";
    try {
      const parsed = new URL(str, window.location.href);
      if (
        (parsed.hostname === "www.google.com" || parsed.hostname === "google.com") &&
        parsed.pathname === "/url"
      ) {
        const q = parsed.searchParams.get("q") || parsed.searchParams.get("url");
        if (q) return q;
      }
      if (parsed.hostname.endsWith("safelinks.protection.outlook.com")) {
        const target = parsed.searchParams.get("url");
        if (target) return target;
      }
    } catch {
      // ignore invalid URL
    }
    return str;
  }

  function normalizeUrlForMatch(rawUrl) {
    const unwrapped = unwrapEmailUrl(rawUrl);
    if (!unwrapped) return { full: "", host: "" };
    try {
      const parsed = new URL(
        /^[a-z]+:/i.test(unwrapped) ? unwrapped : `http://${unwrapped}`
      );
      const cleanPath = parsed.pathname.replace(/\/+$/, "");
      return {
        full: `${parsed.protocol}//${parsed.hostname.toLowerCase()}${cleanPath}${parsed.search}`.replace(
          /\/+$/,
          ""
        ),
        host: parsed.hostname.toLowerCase().replace(/\.+$/, ""),
      };
    } catch {
      return { full: unwrapped.toLowerCase().replace(/\/+$/, ""), host: "" };
    }
  }

  function isSuspiciousUrlFinding(u) {
    if (!u || typeof u !== "object") return false;
    return Boolean(
      u.display_mismatch ||
        u.is_punycode ||
        u.has_homoglyphs ||
        u.lookalike_match ||
        u.userinfo_spoof ||
        u.subdomain_brand_stuffing ||
        u.is_ip_host ||
        u.dangerous_scheme ||
        u.is_shortener ||
        u.is_tunnel_host ||
        (Array.isArray(u.unwrapped_urls) && u.unwrapped_urls.length > 0) ||
        u.non_standard_port
    );
  }

  function buildLinkShieldReason(finding) {
    const reasons = [];
    if (finding.lookalike_match) {
      reasons.push(
        `Lookalike domain impersonating ${finding.lookalike_match.brand} (${finding.lookalike_match.brand_domain || ""}).`
      );
    }
    if (finding.display_mismatch) {
      reasons.push("The visible link text pretends to go to a different website than the real destination.");
    }
    if (finding.is_punycode || finding.has_homoglyphs) {
      reasons.push("Uses Punycode or lookalike Unicode homoglyph characters to spoof a trusted domain.");
    }
    if (finding.userinfo_spoof) {
      reasons.push(`Contains an '@' authority spoof (${finding.userinfo_prefix || ""}) to mask the real host.`);
    }
    if (finding.subdomain_brand_stuffing) {
      reasons.push(
        `Stuffs the brand name '${finding.subdomain_brand_stuffing.brand}' into a subdomain of an unrelated host.`
      );
    }
    if (finding.is_ip_host) {
      reasons.push("Points directly to a raw IP address instead of a verified domain name.");
    }
    if (finding.dangerous_scheme) {
      reasons.push(`Uses a dangerous '${finding.dangerous_scheme}:' URI scheme.`);
    }
    if (finding.is_shortener) {
      reasons.push("Uses a URL shortener that hides the final destination.");
    }
    if (finding.is_tunnel_host) {
      reasons.push("Points to an ephemeral tunneling host often used in credential-harvesting kits.");
    }
    if (Array.isArray(finding.unwrapped_urls) && finding.unwrapped_urls.length > 0) {
      reasons.push("Wraps a secondary redirect URL inside query parameters.");
    }
    if (finding.non_standard_port) {
      reasons.push(`Connects over non-standard port ${finding.non_standard_port}.`);
    }
    return reasons.join(" ") || "Flagged as suspicious by Aegis URL forensics.";
  }

  function closeLinkShieldModal() {
    const existing = document.getElementById("aegis-link-shield-modal");
    if (existing) existing.remove();
  }

  function showLinkShieldModal({ displayText, targetUrl, finding }) {
    closeLinkShieldModal();

    const backdrop = document.createElement("div");
    backdrop.id = "aegis-link-shield-modal";
    backdrop.className = "aegis-shield-backdrop";
    backdrop.setAttribute("data-aegis-ui", "true");
    backdrop.setAttribute("role", "dialog");
    backdrop.setAttribute("aria-modal", "true");
    backdrop.setAttribute("aria-label", "Aegis Link Shield");

    const modal = document.createElement("div");
    modal.className = "aegis-shield-modal";

    // Header
    const header = document.createElement("div");
    header.className = "aegis-shield-header";

    const titleWrap = document.createElement("div");
    titleWrap.className = "aegis-shield-title-wrap";

    const iconBox = document.createElement("div");
    iconBox.className = "aegis-shield-badge-icon";
    iconBox.innerHTML =
      '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>';

    const titleText = document.createElement("div");
    titleText.className = "aegis-shield-title";
    titleText.textContent = "AEGIS LINK SHIELD · CLICK INTERCEPTED";

    titleWrap.appendChild(iconBox);
    titleWrap.appendChild(titleText);

    const sevBadge = document.createElement("span");
    sevBadge.className = "aegis-shield-severity";
    sevBadge.textContent =
      finding.lookalike_match || finding.has_homoglyphs || finding.dangerous_scheme
        ? "HIGH RISK"
        : "SUSPICIOUS";

    header.appendChild(titleWrap);
    header.appendChild(sevBadge);

    // Body
    const body = document.createElement("div");
    body.className = "aegis-shield-body";

    const compare = document.createElement("div");
    compare.className = "aegis-shield-compare";

    const showedBox = document.createElement("div");
    showedBox.className = "aegis-shield-box";
    const showedLabel = document.createElement("div");
    showedLabel.className = "aegis-shield-label";
    showedLabel.textContent = "WHAT THE EMAIL SHOWED:";
    const showedVal = document.createElement("div");
    showedVal.className = "aegis-shield-value";
    showedVal.textContent = displayText || targetUrl;
    showedBox.appendChild(showedLabel);
    showedBox.appendChild(showedVal);

    const realBox = document.createElement("div");
    realBox.className = "aegis-shield-box is-danger";
    const realLabel = document.createElement("div");
    realLabel.className = "aegis-shield-label";
    realLabel.textContent = "REAL DESTINATION HOST:";
    const realHost = finding.host || normalizeUrlForMatch(targetUrl).host || targetUrl;
    const hostTiles = document.createElement("div");
    hostTiles.className = "aegis-host-tiles";
    const spoofSet = new Set(Array.isArray(finding.highlight_indices) ? finding.highlight_indices : []);
    for (let i = 0; i < realHost.length; i += 1) {
      const tile = document.createElement("span");
      tile.className = spoofSet.has(i) ? "aegis-char-tile is-spoof" : "aegis-char-tile";
      tile.textContent = realHost[i];
      hostTiles.appendChild(tile);
    }
    realBox.appendChild(realLabel);
    realBox.appendChild(hostTiles);

    compare.appendChild(showedBox);
    compare.appendChild(realBox);

    const reasonEl = document.createElement("div");
    reasonEl.className = "aegis-shield-reason";
    reasonEl.textContent = buildLinkShieldReason(finding);

    body.appendChild(compare);
    body.appendChild(reasonEl);

    // Actions
    const actions = document.createElement("div");
    actions.className = "aegis-shield-actions";

    const safeBtn = document.createElement("button");
    safeBtn.type = "button";
    safeBtn.className = "aegis-btn-safe";
    safeBtn.textContent = "Back to Safety";
    safeBtn.addEventListener("click", closeLinkShieldModal);

    const unsafeBtn = document.createElement("button");
    unsafeBtn.type = "button";
    unsafeBtn.className = "aegis-btn-unsafe";
    unsafeBtn.textContent = "Proceed anyway (Unsafe)";
    unsafeBtn.addEventListener("click", () => {
      closeLinkShieldModal();
      window.open(targetUrl, "_blank", "noopener,noreferrer");
    });

    actions.appendChild(safeBtn);
    actions.appendChild(unsafeBtn);

    modal.appendChild(header);
    modal.appendChild(body);
    modal.appendChild(actions);
    backdrop.appendChild(modal);
    document.body.appendChild(backdrop);

    safeBtn.focus();

    backdrop.addEventListener("click", (ev) => {
      if (ev.target === backdrop) closeLinkShieldModal();
    });

    const onKeyDown = (ev) => {
      if (ev.key === "Escape") {
        closeLinkShieldModal();
        document.removeEventListener("keydown", onKeyDown, true);
      }
    };
    document.addEventListener("keydown", onKeyDown, true);
  }

  function applyLinkShield(bodyEl, urlFindings) {
    if (!bodyEl || !Array.isArray(urlFindings) || urlFindings.length === 0) return;
    const flagged = urlFindings.filter(isSuspiciousUrlFinding);
    if (flagged.length === 0) return;

    const byFull = new Map();
    const byHost = new Map();
    flagged.forEach((f) => {
      const norm = normalizeUrlForMatch(f.url);
      if (norm.full) byFull.set(norm.full, f);
      if (f.host) byHost.set(f.host.toLowerCase(), f);
      if (norm.host) byHost.set(norm.host, f);
    });

    bodyEl.querySelectorAll("a[href]").forEach((anchor) => {
      if (anchor.closest("[data-aegis-ui]")) return;
      if (anchor.getAttribute("data-aegis-hooked") === "true") return;

      const rawHref = anchor.getAttribute("href") || "";
      const safeRedirect = anchor.getAttribute("data-saferedirecturl") || "";
      const normHref = normalizeUrlForMatch(rawHref);
      const normSafe = normalizeUrlForMatch(safeRedirect);

      const matched =
        byFull.get(normSafe.full) ||
        byFull.get(normHref.full) ||
        byHost.get(normSafe.host) ||
        byHost.get(normHref.host);

      if (!matched) return;

      anchor.setAttribute("data-aegis-blocked", "true");
      anchor.setAttribute("data-aegis-hooked", "true");

      const targetUrl = unwrapEmailUrl(safeRedirect || rawHref);
      const displayText = (anchor.textContent || "").trim() || rawHref;

      anchor.addEventListener(
        "click",
        (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          if (typeof ev.stopImmediatePropagation === "function") {
            ev.stopImmediatePropagation();
          }
          showLinkShieldModal({
            displayText,
            targetUrl,
            finding: matched,
          });
        },
        true
      );
    });
  }

  /* ========================================================================
     FEATURE 2: Live "Quishing" QR Blur & Stamp Overlay
     ======================================================================== */
  function blobToBase64(blob) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onloadend = () => {
        const res = String(reader.result || "");
        const idx = res.indexOf(",");
        resolve(idx >= 0 ? res.slice(idx + 1) : res);
      };
      reader.onerror = () => reject(new Error("FileReader error"));
      reader.readAsDataURL(blob);
    });
  }

  async function readImageBase64(img) {
    const src = img.currentSrc || img.src || "";
    if (!src) return null;
    if (src.startsWith("data:image/")) {
      const idx = src.indexOf(",");
      return idx >= 0 ? src.slice(idx + 1) : null;
    }

    try {
      const res = await fetch(src, { credentials: "include" });
      if (res.ok) {
        const blob = await res.blob();
        if (blob.size > 0 && blob.size <= 5 * 1024 * 1024 && (!blob.type || blob.type.startsWith("image/"))) {
          return await blobToBase64(blob);
        }
      }
    } catch {
      // Fallback to canvas or background fetch
    }

    try {
      const canvas = document.createElement("canvas");
      canvas.width = img.naturalWidth;
      canvas.height = img.naturalHeight;
      const ctx = canvas.getContext("2d");
      if (ctx) {
        ctx.drawImage(img, 0, 0);
        const dataUrl = canvas.toDataURL("image/png");
        const idx = dataUrl.indexOf(",");
        if (idx >= 0) return dataUrl.slice(idx + 1);
      }
    } catch {
      // Tainted canvas; fallback to background.js
    }

    return new Promise((resolve) => {
      chrome.runtime.sendMessage({ type: "FETCH_IMAGE_B64", url: src }, (resp) => {
        if (chrome.runtime.lastError || !resp || !resp.ok) {
          resolve(null);
          return;
        }
        resolve(resp.data_b64 || null);
      });
    });
  }

  function applyQrBlurOverlay(img, result) {
    if (!img || !img.parentElement) return;
    if (img.closest(".aegis-qr-wrapper")) return;

    const wrapper = document.createElement("div");
    wrapper.className = "aegis-qr-wrapper";
    wrapper.setAttribute("data-aegis-ui", "true");

    img.parentElement.insertBefore(wrapper, img);
    wrapper.appendChild(img);
    img.classList.add("aegis-qr-blurred");

    const overlay = document.createElement("div");
    overlay.className = "aegis-qr-overlay";
    overlay.setAttribute("data-aegis-ui", "true");

    const badge = document.createElement("span");
    badge.className = result.is_suspicious
      ? "aegis-qr-badge is-suspicious"
      : "aegis-qr-badge is-benign";
    badge.textContent = result.is_suspicious
      ? "QUISHING TRAP — DO NOT SCAN"
      : "QR LINK DETECTED";

    const hostEl = document.createElement("div");
    hostEl.className = "aegis-qr-host";
    hostEl.textContent = `Redirects to: ${result.destination_host || result.decoded_url || "unknown"}`;

    const reasonEl = document.createElement("div");
    reasonEl.className = "aegis-qr-reason";
    reasonEl.textContent =
      Array.isArray(result.risk_reasons) && result.risk_reasons.length > 0
        ? result.risk_reasons[0]
        : "Embedded QR code redirects outside this email.";

    let revealed = false;
    const toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = "aegis-qr-toggle-btn";
    toggleBtn.textContent = "Reveal Image";
    toggleBtn.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      revealed = !revealed;
      img.classList.toggle("aegis-qr-blurred", !revealed);
      overlay.classList.toggle("is-revealed", revealed);
      toggleBtn.textContent = revealed ? "Re-Blur QR" : "Reveal Image";
    });

    overlay.appendChild(badge);
    overlay.appendChild(hostEl);
    overlay.appendChild(reasonEl);
    overlay.appendChild(toggleBtn);
    wrapper.appendChild(overlay);
  }

  function appendQrFindingToBanner(banner, qrResults) {
    if (!banner || !Array.isArray(qrResults) || qrResults.length === 0) return;

    const detected = qrResults.filter((r) => r.has_qr && (r.decoded_url || r.destination_host));
    if (detected.length === 0) return;

    const explanation = banner.querySelector(".aegis-explanation");
    const first = detected[0];
    const targetDisplay = first.decoded_url || first.destination_host;
    const prefix = first.is_suspicious
      ? `Quishing QR detected — opens: ${targetDisplay}`
      : `QR code detected — opens: ${targetDisplay}`;

    if (explanation) {
      const current = explanation.textContent || "";
      if (!current.includes(targetDisplay)) {
        explanation.textContent =
          current && current !== "No phishing indicators detected"
            ? `${prefix} · ${current}`
            : prefix;
      }
    }

    if (first.is_suspicious) {
      const pill = banner.querySelector(".aegis-score-pill");
      if (pill && !pill.classList.contains("is-high")) {
        pill.classList.remove("is-low", "is-medium");
        pill.classList.add("is-high");
        pill.textContent = "QUISHING · HIGH RISK";
      }
    }
  }

  async function scanBodyImagesForQr(bodyEl, messageCard, banner) {
    if (!bodyEl) return;
    const searchRoot = messageCard && messageCard !== document ? messageCard : bodyEl;
    const imgs = Array.from(searchRoot.querySelectorAll("img"));
    const candidates = [];
    const imgById = new Map();

    for (let i = 0; i < imgs.length && candidates.length < 10; i += 1) {
      const img = imgs[i];
      if (img.closest("[data-aegis-ui], .aegis-banner")) continue;
      if (img.classList.contains("ajn") || img.classList.contains("ajz")) continue;
      if (img.getAttribute("data-aegis-qr-checked") === "true") continue;

      if (!img.complete) {
        if (img.getAttribute("data-aegis-qr-wait") !== "true") {
          img.setAttribute("data-aegis-qr-wait", "true");
          img.addEventListener(
            "load",
            () => {
              void scanBodyImagesForQr(bodyEl, messageCard, banner);
            },
            { once: true }
          );
        }
        continue;
      }

      const w = img.naturalWidth || Number(img.getAttribute("width")) || img.clientWidth || 0;
      const h = img.naturalHeight || Number(img.getAttribute("height")) || img.clientHeight || 0;
      if (w < 60 || h < 60) continue;

      img.setAttribute("data-aegis-qr-checked", "true");
      const b64 = await readImageBase64(img);
      if (!b64) {
        console.warn("[Aegis QR] Could not read image bytes for", img.src);
        continue;
      }

      const id = `qr-${Date.now()}-${i}`;
      candidates.push({ id, data_b64: b64 });
      imgById.set(id, img);
    }

    if (candidates.length === 0) return;

    chrome.runtime.sendMessage(
      { type: "SCAN_IMAGES_QR", images: candidates },
      (response) => {
        if (chrome.runtime.lastError) {
          console.warn("[Aegis QR] Message error:", chrome.runtime.lastError.message);
          return;
        }
        if (!response || !response.ok) {
          console.warn("[Aegis QR] Backend scan failed:", response?.error || "Unknown error");
          const exp = banner?.querySelector(".aegis-explanation");
          if (exp) {
            exp.textContent = `${exp.textContent} · QR check error: ${response?.error || "backend unreachable"}`;
          }
          return;
        }
        const results = response.data?.results || [];
        results.forEach((res) => {
          if (!res.has_qr) return;
          if (!res.is_suspicious && !res.decoded_url) return;
          const targetImg = imgById.get(res.id);
          if (targetImg) {
            applyQrBlurOverlay(targetImg, res);
          }
        });
        appendQrFindingToBanner(banner, results);
      }
    );
  }

  /* ========================================================================
     FEATURE 3: Inline Psychological Manipulation Highlights & Floating Tooltip
     ======================================================================== */
  const TACTIC_WHY = {
    Urgency: "Creates artificial time pressure so you act before double-checking.",
    Authority: "Borrows executive or institutional authority to discourage questioning.",
    "Credential/Payment": "Directs you to enter credentials, reset passwords, or send funds.",
    Isolation: "Discourages verifying with colleagues or official channels.",
  };

  let manipTooltipEl = null;

  function ensureManipTooltip() {
    if (manipTooltipEl && document.body.contains(manipTooltipEl)) {
      return manipTooltipEl;
    }
    const tip = document.createElement("div");
    tip.id = "aegis-manip-tooltip";
    tip.className = "aegis-manip-tooltip";
    tip.setAttribute("data-aegis-ui", "true");
    tip.setAttribute("role", "tooltip");
    document.body.appendChild(tip);
    manipTooltipEl = tip;
    return tip;
  }

  function hideManipTooltip() {
    if (manipTooltipEl) {
      manipTooltipEl.classList.remove("is-visible");
    }
  }

  function showManipTooltip(markEl) {
    const bodyEl = markEl.closest("[data-aegis-highlights]");
    if (bodyEl && bodyEl.getAttribute("data-aegis-highlights") === "off") return;

    const tip = ensureManipTooltip();
    const tactic = markEl.getAttribute("data-tactic") || "Urgency";
    const conf = markEl.getAttribute("data-confidence") || "75";
    const reason = markEl.getAttribute("data-reason") || "Social-engineering cue detected.";
    const why = TACTIC_WHY[tactic] || "Uses psychological pressure to influence your decision.";

    tip.innerHTML = "";
    const head = document.createElement("div");
    head.className = "aegis-manip-tooltip-head";

    const pill = document.createElement("span");
    pill.className = "aegis-tactic-pill";
    pill.setAttribute("data-tactic", tactic);
    pill.textContent = tactic.toUpperCase();

    const confEl = document.createElement("span");
    confEl.className = "aegis-tactic-conf";
    confEl.textContent = `${conf}% confidence`;

    head.appendChild(pill);
    head.appendChild(confEl);

    const whyEl = document.createElement("div");
    whyEl.className = "aegis-manip-why";
    whyEl.textContent = why;

    const reasonEl = document.createElement("div");
    reasonEl.className = "aegis-manip-reason";
    reasonEl.textContent = reason;

    tip.appendChild(head);
    tip.appendChild(whyEl);
    tip.appendChild(reasonEl);

    tip.classList.add("is-visible");

    const rect = markEl.getBoundingClientRect();
    const tipRect = tip.getBoundingClientRect();
    let top = rect.top - tipRect.height - 8;
    if (top < 8) {
      top = rect.bottom + 8;
    }
    let left = rect.left;
    if (left + tipRect.width > window.innerWidth - 12) {
      left = Math.max(12, window.innerWidth - tipRect.width - 12);
    }
    tip.style.top = `${Math.round(top)}px`;
    tip.style.left = `${Math.round(left)}px`;
  }

  function applyManipulationHighlights(bodyEl, spans) {
    if (!bodyEl || !Array.isArray(spans) || spans.length === 0) return;
    if (bodyEl.getAttribute("data-aegis-highlights-applied") === "true") return;

    bodyEl.setAttribute("data-aegis-highlights-applied", "true");
    if (!bodyEl.getAttribute("data-aegis-highlights")) {
      bodyEl.setAttribute("data-aegis-highlights", "on");
    }

    const walker = document.createTreeWalker(bodyEl, NodeFilter.SHOW_TEXT, {
      acceptNode(node) {
        if (!node.nodeValue || !node.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
        const parent = node.parentElement;
        if (!parent) return NodeFilter.FILTER_REJECT;
        if (parent.closest("script, style, noscript, textarea, a, [data-aegis-ui], .aegis-banner, .aegis-manip-mark")) {
          return NodeFilter.FILTER_REJECT;
        }
        return NodeFilter.FILTER_ACCEPT;
      },
    });

    const textNodes = [];
    let current = walker.nextNode();
    while (current) {
      textNodes.push(current);
      current = walker.nextNode();
    }

    spans.forEach((span) => {
      const phrase = String(span?.text || "").trim();
      if (phrase.length < 8) return;
      const lowerPhrase = phrase.toLowerCase();
      const tactic = span.tactic || "Urgency";
      const confPct = Math.round(Number(span.confidence || 0.75) * 100);
      const reason = span.reason || "Psychological manipulation indicator.";

      for (let i = 0; i < textNodes.length; i += 1) {
        const tNode = textNodes[i];
        if (!tNode.parentNode) continue;
        const val = tNode.nodeValue || "";
        const idx = val.toLowerCase().indexOf(lowerPhrase);
        if (idx === -1) continue;

        const before = val.slice(0, idx);
        const matchText = val.slice(idx, idx + phrase.length);
        const after = val.slice(idx + phrase.length);

        const frag = document.createDocumentFragment();
        if (before) frag.appendChild(document.createTextNode(before));

        const mark = document.createElement("mark");
        mark.className = "aegis-manip-mark";
        mark.setAttribute("data-aegis-ui", "true");
        mark.setAttribute("data-tactic", tactic);
        mark.setAttribute("data-confidence", String(confPct));
        mark.setAttribute("data-reason", reason);
        mark.setAttribute("tabindex", "0");
        mark.textContent = matchText;

        mark.addEventListener("mouseenter", () => showManipTooltip(mark));
        mark.addEventListener("focus", () => showManipTooltip(mark));
        mark.addEventListener("mouseleave", hideManipTooltip);
        mark.addEventListener("blur", hideManipTooltip);

        frag.appendChild(mark);

        if (after) {
          const afterNode = document.createTextNode(after);
          frag.appendChild(afterNode);
          textNodes[i] = afterNode;
        }

        tNode.parentNode.replaceChild(frag, tNode);
        break;
      }
    });
  }

  window.addEventListener("scroll", hideManipTooltip, true);

  function scanVisibleEmails() {
    if (!autoScanEnabled) return;
    const targets = detectOpenedEmails();

    targets.forEach((target) => {
      const snippet = (target.bodyText || "").replace(/\s+/g, " ").trim().slice(0, 160);
      const fingerprint = hashKey(
        `${target.fromEmail}|${target.fromName}|${target.subject}|${snippet}`
      );

      if (target.bodyEl.getAttribute("data-aegis-scanned") === fingerprint) {
        return;
      }

      target.bodyEl.setAttribute("data-aegis-scanned", fingerprint);
      const banner = renderScanningBanner(target.bodyEl);
      const rawEmail = buildRfc822Eml(target);

      chrome.runtime.sendMessage(
        { type: "ANALYZE_EMAIL", rawEmail },
        (response) => {
          if (chrome.runtime.lastError) {
            renderErrorBanner(banner, chrome.runtime.lastError.message);
            return;
          }
          if (!response || !response.ok) {
            renderErrorBanner(banner, response?.error || "Analysis failed");
            return;
          }
          renderResultBanner(banner, response.data, target.bodyEl);
          applyLinkShield(target.bodyEl, response.data?.urls || []);
          const manipSpans = Array.isArray(response.data?.nlp?.spans)
            ? response.data.nlp.spans
            : Array.isArray(response.data?.manipulation_spans)
            ? response.data.manipulation_spans
            : [];
          applyManipulationHighlights(target.bodyEl, manipSpans);
          void scanBodyImagesForQr(target.bodyEl, target.messageCard, banner);
        }
      );
    });
  }

  function scheduleScan() {
    if (!autoScanEnabled) return;
    if (debounceTimer) clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => {
      scanVisibleEmails();
    }, DEBOUNCE_MS);
  }

  const observer = new MutationObserver((mutations) => {
    const hasNonAegisMutation = mutations.some((m) => {
      const targetEl = m.target instanceof Element ? m.target : m.target?.parentElement;
      if (targetEl && targetEl.closest("[data-aegis-ui], .aegis-banner")) return false;
      return true;
    });
    if (hasNonAegisMutation) {
      scheduleScan();
    }
  });

  function init() {
    chrome.storage.local.get([STORAGE_KEY_AUTO_SCAN], (res) => {
      autoScanEnabled =
        typeof res?.[STORAGE_KEY_AUTO_SCAN] === "boolean"
          ? res[STORAGE_KEY_AUTO_SCAN]
          : true;

      if (document.body) {
        observer.observe(document.body, {
          childList: true,
          subtree: true,
        });
      }
      if (autoScanEnabled) {
        scheduleScan();
      }
    });

    chrome.storage.onChanged.addListener((changes, areaName) => {
      if (areaName !== "local" || !changes[STORAGE_KEY_AUTO_SCAN]) return;
      autoScanEnabled = Boolean(changes[STORAGE_KEY_AUTO_SCAN].newValue);
      if (autoScanEnabled) {
        scheduleScan();
      }
    });
  }

  init();
})();
