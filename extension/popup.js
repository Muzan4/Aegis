(() => {
  const DEFAULT_API_URL = "https://muzanzz-aegis-api.hf.space";
  const STORAGE_KEY = "aegisApiUrl";
  const STORAGE_KEY_AUTO_SCAN = "autoScanEnabled";

  const autoScanToggle = document.getElementById("autoScanToggle");

  const serverToggleBtn = document.getElementById("serverToggleBtn");
  const serverPanel = document.getElementById("serverPanel");
  const serverDot = document.getElementById("serverDot");
  const serverLabel = document.getElementById("serverLabel");
  const apiUrlInput = document.getElementById("apiUrlInput");
  const saveApiBtn = document.getElementById("saveApiBtn");

  const inspectBtn = document.getElementById("inspectBtn");
  const inspectBtnText = document.getElementById("inspectBtnText");
  const sampleBtn = document.getElementById("sampleBtn");
  const decloakSampleBtn = document.getElementById("decloakSampleBtn");

  const errorCard = document.getElementById("errorCard");
  const errorKindBadge = document.getElementById("errorKindBadge");
  const errorTitle = document.getElementById("errorTitle");
  const errorMsg = document.getElementById("errorMsg");
  const errorAction = document.getElementById("errorAction");
  const errorHint = document.getElementById("errorHint");

  const resultsPanel = document.getElementById("resultsPanel");
  const scoreValue = document.getElementById("scoreValue");
  const verdictBadge = document.getElementById("verdictBadge");
  const verdictIcon = document.getElementById("verdictIcon");
  const verdictText = document.getElementById("verdictText");
  const emailSubject = document.getElementById("emailSubject");
  const emailFrom = document.getElementById("emailFrom");
  const pillarGrid = document.getElementById("pillarGrid");
  const advisoryBox = document.getElementById("advisoryBox");
  const nextStepText = document.getElementById("nextStepText");
  const spotlightCard = document.getElementById("spotlightCard");
  const spotlightCount = document.getElementById("spotlightCount");
  const spotlightList = document.getElementById("spotlightList");
  const findingsCount = document.getElementById("findingsCount");
  const findingsList = document.getElementById("findingsList");
  const contextNote = document.getElementById("contextNote");
  const openWorkbenchBtn = document.getElementById("openWorkbenchBtn");

  let currentApiUrl = DEFAULT_API_URL;

  function normalizeApiUrl(raw) {
    const trimmed = (raw || "").trim().replace(/\/+$/, "");
    if (!trimmed) return DEFAULT_API_URL;
    if (!/^https?:\/\//i.test(trimmed)) return `http://${trimmed}`;
    return trimmed;
  }

  function updateServerBadge(url) {
    try {
      const parsed = new URL(url);
      serverLabel.textContent = parsed.host;
    } catch {
      serverLabel.textContent = url;
    }
  }

  async function loadSavedApiUrl() {
    return new Promise((resolve) => {
      chrome.storage.local.get([STORAGE_KEY], (res) => {
        const url = normalizeApiUrl(res?.[STORAGE_KEY] || DEFAULT_API_URL);
        resolve(url);
      });
    });
  }

  async function saveApiUrl(url) {
    return new Promise((resolve) => {
      chrome.storage.local.set({ [STORAGE_KEY]: url }, () => resolve());
    });
  }

  async function checkBackendHealth(url) {
    try {
      const res = await fetch(`${url}/health`, { method: "GET" });
      serverDot.classList.toggle("offline", !res.ok);
    } catch {
      serverDot.classList.add("offline");
    }
  }

  function showError({ kind, title, message, action, showCommandHint }) {
    resultsPanel.classList.add("hidden");
    errorKindBadge.textContent = kind || "ERROR";
    errorTitle.textContent = title;
    errorMsg.textContent = message;

    if (action) {
      errorAction.textContent = action;
      errorAction.classList.remove("hidden");
    } else {
      errorAction.classList.add("hidden");
    }

    errorHint.classList.toggle("hidden", !showCommandHint);
    errorCard.classList.remove("hidden");
  }

  function clearError() {
    errorCard.classList.add("hidden");
  }

  function setBusy(busy, label) {
    inspectBtn.disabled = busy;
    sampleBtn.disabled = busy;
    if (decloakSampleBtn) decloakSampleBtn.disabled = busy;
    inspectBtnText.textContent = label || "Inspect Active Tab Email";
  }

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

  // Runs inside the active tab via chrome.scripting.executeScript
  async function extractDomEmail() {
    const host = window.location.hostname.toLowerCase();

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

    async function collectImgPayloads(root) {
      if (!root) return [];
      const seen = new Set();
      const out = [];
      const imgs = Array.from(root.querySelectorAll("img"));
      for (let i = 0; i < imgs.length && out.length < 10; i += 1) {
        const img = imgs[i];
        if (img.closest("[data-aegis-ui], .aegis-banner")) continue;
        if (img.classList.contains("ajn") || img.classList.contains("ajz")) continue;
        const w = img.naturalWidth || Number(img.getAttribute("width")) || img.clientWidth || 0;
        const h = img.naturalHeight || Number(img.getAttribute("height")) || img.clientHeight || 0;
        if (w < 60 || h < 60) continue;
        const src = img.currentSrc || img.src || "";
        if (!src || seen.has(src)) continue;
        seen.add(src);

        let b64 = null;
        if (src.startsWith("data:image/")) {
          const idx = src.indexOf(",");
          b64 = idx >= 0 ? src.slice(idx + 1) : null;
        }
        if (!b64) {
          try {
            const res = await fetch(src, { credentials: "include" });
            if (res.ok) {
              const blob = await res.blob();
              if (blob.size > 0 && blob.size <= 5 * 1024 * 1024 && (!blob.type || blob.type.startsWith("image/"))) {
                b64 = await new Promise((resolve) => {
                  const reader = new FileReader();
                  reader.onloadend = () => {
                    const r = String(reader.result || "");
                    const idx = r.indexOf(",");
                    resolve(idx >= 0 ? r.slice(idx + 1) : null);
                  };
                  reader.onerror = () => resolve(null);
                  reader.readAsDataURL(blob);
                });
              }
            }
          } catch {
            // fallback to canvas / background
          }
        }
        if (!b64) {
          try {
            const canvas = document.createElement("canvas");
            canvas.width = img.naturalWidth;
            canvas.height = img.naturalHeight;
            const ctx = canvas.getContext("2d");
            if (ctx) {
              ctx.drawImage(img, 0, 0);
              const dataUrl = canvas.toDataURL("image/png");
              const idx = dataUrl.indexOf(",");
              if (idx >= 0) b64 = dataUrl.slice(idx + 1);
            }
          } catch {
            // tainted canvas
          }
        }
        out.push({ url: src, b64 });
      }
      return out;
    }

    // 1. Gmail
    if (host.includes("mail.google.com")) {
      const subjectEl = document.querySelector("h2.hP");
      const senderEl =
        document.querySelector("span.gD[email]") ||
        document.querySelector("span[email]");
      const bodyEl =
        document.querySelector("div.a3s.aiL") ||
        document.querySelector("div.a3s");

      const messageCard = bodyEl
        ? bodyEl.closest("div.adn, div.gs, div[role='listitem']") || bodyEl
        : document.body;

      if (bodyEl || subjectEl) {
        return {
          provider: "gmail",
          subject: subjectEl ? subjectEl.textContent.trim() : document.title,
          fromEmail: senderEl ? senderEl.getAttribute("email") || "" : "",
          fromName: senderEl
            ? senderEl.getAttribute("name") || senderEl.textContent.trim()
            : "",
          bodyHtml: bodyEl ? bodyEl.innerHTML : "",
          bodyText: bodyEl ? bodyEl.innerText : "",
          links: collectLinks(bodyEl || document.body),
          imgUrls: await collectImgPayloads(messageCard),
        };
      }
    }

    // 2. Outlook Web
    if (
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
      const bodyEl =
        document.querySelector('[aria-label="Message body"]') ||
        document.querySelector('[role="document"]');

      const rawTitle = senderEl ? senderEl.getAttribute("title") || "" : "";
      const emailMatch = rawTitle.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);

      if (bodyEl || subjectEl) {
        return {
          provider: "outlook",
          subject: subjectEl ? subjectEl.textContent.trim() : document.title,
          fromEmail: emailMatch ? emailMatch[0] : "",
          fromName: senderEl ? senderEl.textContent.trim() : "",
          bodyHtml: bodyEl ? bodyEl.innerHTML : "",
          bodyText: bodyEl ? bodyEl.innerText : "",
          links: collectLinks(bodyEl || document.body),
          imgUrls: await collectImgPayloads(bodyEl || document.body),
        };
      }
    }

    // 3. Generic Webmail / Page Fallback
    return {
      provider: "generic",
      subject: document.title || "Captured Web Page",
      fromEmail: "",
      fromName: host,
      bodyHtml: "",
      bodyText: document.body ? document.body.innerText.slice(0, 25000) : "",
      links: collectLinks(document.body),
    };
  }

  function renderPillars(data, isDomScan) {
    pillarGrid.innerHTML = "";
    const forensics = data.headers?.forensics || {};
    const auth = forensics.authentication || {};
    const spf = (auth.spf?.status || "none").toLowerCase();
    const dkim = (auth.dkim?.status || "none").toLowerCase();
    const dmarc = (auth.dmarc?.status || "none").toLowerCase();
    const authFailed =
      spf === "fail" ||
      spf === "softfail" ||
      dkim === "fail" ||
      dmarc === "fail" ||
      Boolean(forensics.reply_to_mismatch) ||
      Boolean(forensics.return_path_mismatch);

    const urls = Array.isArray(data.urls) ? data.urls : [];
    const badUrls = urls.filter(
      (u) =>
        u.display_mismatch ||
        u.is_punycode ||
        u.has_homoglyphs ||
        Boolean(u.lookalike_match) ||
        u.source === "qr_code"
    );

    const decloak = data.decloak || {};
    const hiddenCount =
      (decloak.zero_width_count || 0) +
      (decloak.hidden_css_snippets?.length || 0) +
      (decloak.tracking_pixels?.length || 0) +
      (decloak.suspicious_tags?.length || 0);

    const nlp = data.nlp || {};
    const nlpFlagged =
      (nlp.spans?.length || 0) > 0 || (nlp.phishing_probability || 0) >= 0.45;

    const items = [
      {
        label: "Sender Identity",
        status: authFailed
          ? "Auth / Reply Mismatch"
          : isDomScan
          ? "DOM Only (No Headers)"
          : "Verified",
        tone: authFailed ? "danger" : isDomScan ? "warn" : "ok",
      },
      {
        label: "Links & QR",
        status:
          badUrls.length > 0
            ? `${badUrls.length} Suspicious Link${badUrls.length === 1 ? "" : "s"}`
            : "No Traps Found",
        tone: badUrls.length > 0 ? "danger" : "ok",
      },
      {
        label: "Hidden HTML",
        status:
          hiddenCount > 0
            ? `${hiddenCount} Hidden Element${hiddenCount === 1 ? "" : "s"}`
            : "Clean Markup",
        tone: hiddenCount > 0 ? "warn" : "ok",
      },
      {
        label: "Language & Tone",
        status: nlpFlagged ? "Manipulation Found" : "Normal Tone",
        tone: nlpFlagged ? "danger" : "ok",
      },
    ];

    items.forEach((p) => {
      const div = document.createElement("div");
      div.className = `pillar-pill ${p.tone}`;

      const lbl = document.createElement("span");
      lbl.className = "pillar-label";
      lbl.textContent = p.label;

      const st = document.createElement("span");
      st.className = "pillar-status";
      st.textContent = p.status;

      div.appendChild(lbl);
      div.appendChild(st);
      pillarGrid.appendChild(div);
    });
  }

  function renderSpotlight(data) {
    const tricks = [];
    const decloak = data.decloak || {};
    const urls = Array.isArray(data.urls) ? data.urls : [];
    const forensics = data.headers?.forensics || {};

    if ((decloak.tracking_pixels?.length || 0) > 0) {
      tricks.push({
        title: `1×1 Spy Pixel (${decloak.tracking_pixels.length})`,
        desc: "Silently alerts the sender the exact moment you open this email.",
      });
    }
    if ((decloak.hidden_css_snippets?.length || 0) > 0) {
      tricks.push({
        title: `Invisible CSS Text (${decloak.hidden_css_snippets.length})`,
        desc: "Hidden text embedded with CSS tricks to confuse basic spam filters.",
      });
    }
    if ((decloak.zero_width_count || 0) > 0) {
      tricks.push({
        title: `Invisible Characters (${decloak.zero_width_count})`,
        desc: "Zero-width Unicode characters inserted inside words to evade keyword checks.",
      });
    }
    if (forensics.reply_to_mismatch) {
      tricks.push({
        title: `Hidden Reply Trap (${forensics.reply_to_domain || "Mismatch"})`,
        desc: "Hitting Reply sends your message to a different address than the sender shown.",
      });
    }

    urls.forEach((u) => {
      if (u.lookalike_match) {
        tricks.push({
          title: `Lookalike Domain (${u.host})`,
          desc: `Imitates ${u.lookalike_match.brand} (${u.lookalike_match.brand_domain}) to steal credentials.`,
        });
      } else if (u.display_mismatch) {
        tricks.push({
          title: `Disguised Link (${u.host})`,
          desc: `Visible link text pretends to be "${u.display_text}", but clicks go to ${u.host}.`,
        });
      } else if (u.source === "qr_code") {
        tricks.push({
          title: `QR Code Link (${u.host})`,
          desc: `Hides a link inside an image so desktop link scanners miss it.`,
        });
      }
    });

    spotlightList.innerHTML = "";
    if (tricks.length === 0) {
      spotlightCard.classList.add("hidden");
      return;
    }

    spotlightCount.textContent = `${tricks.length}`;
    tricks.forEach((t) => {
      const li = document.createElement("li");
      li.className = "spotlight-item";

      const title = document.createElement("div");
      title.className = "spotlight-title";
      title.textContent = t.title;

      const desc = document.createElement("div");
      desc.className = "spotlight-desc";
      desc.textContent = t.desc;

      li.appendChild(title);
      li.appendChild(desc);
      spotlightList.appendChild(li);
    });
    spotlightCard.classList.remove("hidden");
  }

  function renderResults(data, isDomScan) {
    clearError();
    resultsPanel.classList.remove("hidden");

    const summary = data.summary || {};
    const score = typeof summary.score === "number" ? summary.score : 0;
    const band = (summary.risk_band || "Low").toLowerCase();
    const bandClass = band === "high" ? "high" : band === "medium" ? "medium" : "low";

    scoreValue.textContent = String(score);
    verdictBadge.className = `verdict-badge ${bandClass}`;
    verdictIcon.textContent = bandClass === "high" ? "⚠" : bandClass === "medium" ? "!" : "✓";
    verdictText.textContent = `${bandClass.toUpperCase()} RISK`;

    emailSubject.textContent = data.headers?.subject || "(No Subject)";
    emailFrom.textContent = `From: ${data.headers?.from || "Unknown"}`;

    renderPillars(data, isDomScan);

    advisoryBox.className = `advisory-box ${bandClass}`;
    nextStepText.textContent = summary.next_step || "No guidance available.";

    renderSpotlight(data);

    const rules = Array.isArray(data.rules)
      ? [...data.rules].sort((a, b) => (b.points || 0) - (a.points || 0))
      : [];

    findingsCount.textContent = `${rules.length} flag${rules.length === 1 ? "" : "s"}`;
    findingsList.innerHTML = "";

    if (rules.length === 0) {
      const li = document.createElement("li");
      li.className = "finding-empty";
      li.textContent = "No phishing indicators or deceptive tricks detected.";
      findingsList.appendChild(li);
    } else {
      rules.forEach((rule) => {
        const li = document.createElement("li");
        li.className = "finding-item";

        const top = document.createElement("div");
        top.className = "finding-top";

        const left = document.createElement("div");
        const cat = document.createElement("div");
        cat.className = "finding-cat";
        cat.textContent = rule.category || "Finding";

        const desc = document.createElement("div");
        desc.className = "finding-desc";
        desc.textContent = rule.simple_explanation || rule.forensic_detail || "";

        left.appendChild(cat);
        left.appendChild(desc);

        const pts = document.createElement("span");
        pts.className = "finding-pts";
        pts.textContent = `+${rule.points || 0} pts`;

        top.appendChild(left);
        top.appendChild(pts);
        li.appendChild(top);

        if (rule.forensic_detail) {
          const toggle = document.createElement("button");
          toggle.type = "button";
          toggle.className = "proof-toggle";
          toggle.textContent = "Show technical proof ▾";

          const proof = document.createElement("div");
          proof.className = "proof-box hidden";
          proof.textContent = rule.forensic_detail;

          toggle.addEventListener("click", () => {
            const isNowHidden = proof.classList.toggle("hidden");
            toggle.textContent = isNowHidden
              ? "Show technical proof ▾"
              : "Hide technical proof ▴";
          });

          li.appendChild(toggle);
          li.appendChild(proof);
        }

        findingsList.appendChild(li);
      });
    }

    contextNote.innerHTML = isDomScan
      ? "Webmail DOM scan · Upload <code>.eml</code> in Workbench for full SMTP hop &amp; SPF/DKIM forensics."
      : "Full <code>.eml</code> sample scan · Open Workbench for interactive X-Ray, SMTP hops &amp; PDF export.";
  }

  async function parseApiError(res) {
    const raw = await res.text();
    try {
      const parsed = JSON.parse(raw);
      return parsed.detail || raw || `HTTP ${res.status}`;
    } catch {
      return raw || `HTTP ${res.status}`;
    }
  }

  async function inspectActiveTab() {
    clearError();
    setBusy(true, "Scanning active tab...");

    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab || !tab.id) {
        showError({
          kind: "TAB ERROR",
          title: "No Active Tab",
          message: "Could not find an active browser tab to inspect.",
          action: "Focus a webmail tab or click Run Sample Demo below.",
        });
        return;
      }

      if (
        tab.url &&
        (tab.url.startsWith("chrome://") ||
          tab.url.startsWith("about:") ||
          tab.url.startsWith("edge://") ||
          tab.url.startsWith("chrome-extension://") ||
          tab.url.startsWith("moz-extension://"))
      ) {
        showError({
          kind: "RESTRICTED PAGE",
          title: "Cannot Inspect Browser Page",
          message: `Browser security blocks extensions from reading "${tab.url.split("/")[0]}//" pages.`,
          action: "Open an email in Gmail / Outlook Web, or click Run Sample Demo below.",
        });
        return;
      }

      const injected = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: extractDomEmail,
      });

      const extracted = injected?.[0]?.result;
      if (!extracted || (!extracted.bodyText?.trim() && !extracted.bodyHtml?.trim())) {
        showError({
          kind: "EMPTY CONTENT",
          title: "No Email Content Found",
          message: "Could not extract readable email text or links from this tab.",
          action: "Make sure an email is open in Gmail/Outlook, or click Run Sample Demo.",
        });
        return;
      }

      const rawEml = buildRfc822Eml(extracted);
      const bgRes = await new Promise((resolve, reject) => {
        chrome.runtime.sendMessage(
          { type: "ANALYZE_EMAIL", rawEmail: rawEml },
          (response) => {
            if (chrome.runtime.lastError) {
              reject(new Error(chrome.runtime.lastError.message));
              return;
            }
            resolve(response);
          }
        );
      });

      if (!bgRes || !bgRes.ok) {
        const msg = bgRes?.error || "Analysis failed";
        if (
          msg.includes("Failed to fetch") ||
          msg.includes("NetworkError") ||
          msg.includes("fetch")
        ) {
          throw new Error(msg);
        }
        showError({
          kind: "API ERROR",
          title: "Analysis Error",
          message: msg,
          action: "Check that the backend is healthy or test with Run Sample Demo.",
        });
        return;
      }

      const data = bgRes.data;

      if (Array.isArray(extracted.imgUrls) && extracted.imgUrls.length > 0) {
        const qrImages = [];
        for (let i = 0; i < extracted.imgUrls.length && qrImages.length < 10; i += 1) {
          const item = extracted.imgUrls[i];
          let b64 = typeof item === "object" ? item.b64 : null;
          const url = typeof item === "object" ? item.url : item;
          if (!b64 && url) {
            b64 = await new Promise((resolve) => {
              chrome.runtime.sendMessage({ type: "FETCH_IMAGE_B64", url }, (resp) => {
                if (chrome.runtime.lastError || !resp || !resp.ok) {
                  resolve(null);
                  return;
                }
                resolve(resp.data_b64 || null);
              });
            });
          }
          if (b64) {
            qrImages.push({ id: `popup-qr-${i}`, data_b64: b64 });
          }
        }

        if (qrImages.length > 0) {
          const qrRes = await new Promise((resolve) => {
            chrome.runtime.sendMessage({ type: "SCAN_IMAGES_QR", images: qrImages }, (resp) => {
              if (chrome.runtime.lastError || !resp || !resp.ok) {
                resolve(null);
                return;
              }
              resolve(resp.data);
            });
          });

          const foundQrs = (qrRes?.results || []).filter((r) => r.has_qr && r.decoded_url);
          if (foundQrs.length > 0) {
            data.decloak = data.decloak || {};
            data.decloak.qr_findings = data.decloak.qr_findings || [];
            data.rules = data.rules || [];
            foundQrs.forEach((qr) => {
              data.decloak.qr_findings.push({
                filename: "inline-image",
                decoded: qr.decoded_url,
              });
              data.rules.unshift({
                category: "QR / Quishing",
                points: qr.is_suspicious ? 30 : 10,
                simple_explanation: qr.is_suspicious
                  ? `Quishing QR code opens suspicious link: ${qr.decoded_url} (${(qr.risk_reasons || [])[0] || "flagged domain"})`
                  : `QR code in email opens: ${qr.decoded_url}`,
                forensic_detail: `Decoded QR target: ${qr.decoded_url}`,
              });
            });
            if (foundQrs.some((q) => q.is_suspicious) && data.summary) {
              data.summary.score = Math.min(100, Math.max(Number(data.summary.score || 0) + 30, 66));
              data.summary.risk_band = "High";
            }
          }
        }
      }

      serverDot.classList.remove("offline");
      renderResults(data, true);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const isNetwork =
        msg.includes("Failed to fetch") ||
        msg.includes("NetworkError") ||
        msg.includes("fetch");

      if (isNetwork) {
        serverDot.classList.add("offline");
        showError({
          kind: "OFFLINE",
          title: "Backend Unreachable",
          message: `Could not connect to ${currentApiUrl}.`,
          action: "Start the local FastAPI server or update the URL via the gear button above:",
          showCommandHint: true,
        });
      } else {
        showError({
          kind: "SCRIPT ERROR",
          title: "Inspection Failed",
          message: msg,
          action: "Try refreshing the tab or running the Sample Demo.",
        });
      }
    } finally {
      setBusy(false);
    }
  }

  async function runSampleDemo(sampleName = "02_spoofed_bank_alert.eml") {
    clearError();
    setBusy(true, "Running sample demo...");

    try {
      const res = await fetch(
        `${currentApiUrl}/samples/${encodeURIComponent(sampleName)}`,
        { method: "GET" }
      );
      if (!res.ok) {
        const detail = await parseApiError(res);
        showError({
          kind: `HTTP ${res.status}`,
          title: "Sample Request Failed",
          message: detail,
        });
        return;
      }
      const data = await res.json();
      serverDot.classList.remove("offline");
      renderResults(data, false);
    } catch (err) {
      serverDot.classList.add("offline");
      const msg = err instanceof Error ? err.message : String(err);
      showError({
        kind: "OFFLINE",
        title: "Backend Unreachable",
        message: `Could not reach ${currentApiUrl}/samples (${msg}).`,
        action: "Start the local FastAPI server or update the URL via the gear button above:",
        showCommandHint: true,
      });
    } finally {
      setBusy(false);
    }
  }

  serverToggleBtn.addEventListener("click", () => {
    const isHidden = serverPanel.classList.toggle("hidden");
    serverToggleBtn.setAttribute("aria-expanded", String(!isHidden));
  });

  saveApiBtn.addEventListener("click", async () => {
    currentApiUrl = normalizeApiUrl(apiUrlInput.value);
    apiUrlInput.value = currentApiUrl;
    await saveApiUrl(currentApiUrl);
    updateServerBadge(currentApiUrl);
    await checkBackendHealth(currentApiUrl);
    serverPanel.classList.add("hidden");
    serverToggleBtn.setAttribute("aria-expanded", "false");
  });

  inspectBtn.addEventListener("click", () => void inspectActiveTab());
  sampleBtn.addEventListener("click", () => void runSampleDemo("02_spoofed_bank_alert.eml"));
  decloakSampleBtn?.addEventListener("click", () => void runSampleDemo("04_cloaked_tracking.eml"));

  openWorkbenchBtn.addEventListener("click", () => {
    let workbenchUrl = "http://localhost:3000";
    try {
      const parsed = new URL(currentApiUrl);
      workbenchUrl = `${parsed.protocol}//${parsed.hostname}:3000`;
    } catch {
      // keep default
    }
    chrome.tabs.create({ url: workbenchUrl });
  });

  autoScanToggle?.addEventListener("change", () => {
    chrome.storage.local.set({
      [STORAGE_KEY_AUTO_SCAN]: Boolean(autoScanToggle.checked),
    });
  });

  // Init
  chrome.storage.local.get([STORAGE_KEY_AUTO_SCAN], (res) => {
    if (autoScanToggle) {
      autoScanToggle.checked =
        typeof res?.[STORAGE_KEY_AUTO_SCAN] === "boolean"
          ? res[STORAGE_KEY_AUTO_SCAN]
          : true;
    }
  });

  loadSavedApiUrl().then((url) => {
    currentApiUrl = url;
    apiUrlInput.value = url;
    updateServerBadge(url);
    void checkBackendHealth(url);
  });
})();
