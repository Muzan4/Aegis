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
        if (!bodyEl || !bodyEl.innerText || !bodyEl.innerText.trim()) return;
        if (bodyEl.closest(".aegis-banner")) return;

        const messageCard = bodyEl.closest("div.adn, div.gs, div[role='listitem']") || document;
        const senderEl =
          messageCard.querySelector("span.gD[email]") ||
          messageCard.querySelector("span[email]") ||
          document.querySelector("span.gD[email]") ||
          document.querySelector("span[email]");

        targets.push({
          bodyEl,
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
        if (!bodyEl || !bodyEl.innerText || !bodyEl.innerText.trim()) return;
        if (bodyEl.closest(".aegis-banner")) return;
        targets.push({
          bodyEl,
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

  function renderResultBanner(banner, data) {
    banner.innerHTML = "";

    const score = Number(data?.summary?.score ?? 0);
    const band = String(data?.summary?.risk_band || "Low").toUpperCase();
    const bandClass =
      band === "HIGH" ? "is-high" : band === "MEDIUM" ? "is-medium" : "is-low";
    const rules = Array.isArray(data?.rules) ? data.rules : [];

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
          renderResultBanner(banner, response.data);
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

  const observer = new MutationObserver(() => {
    scheduleScan();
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
