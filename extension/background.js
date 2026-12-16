(() => {
  const DEFAULT_API_URL = "https://muzanzz-aegis-api.hf.space";
  const STORAGE_KEY_API = "aegisApiUrl";

  function normalizeApiUrl(raw) {
    const trimmed = String(raw || "").trim().replace(/\/+$/, "");
    if (!trimmed) return DEFAULT_API_URL;
    if (!/^https?:\/\//i.test(trimmed)) return `http://${trimmed}`;
    return trimmed;
  }

  function getSavedApiUrl() {
    return new Promise((resolve) => {
      chrome.storage.local.get([STORAGE_KEY_API], (res) => {
        resolve(normalizeApiUrl(res?.[STORAGE_KEY_API] || DEFAULT_API_URL));
      });
    });
  }

  async function analyzeEmailPayload(rawEmail) {
    const apiUrl = await getSavedApiUrl();
    const res = await fetch(`${apiUrl}/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ raw_email: rawEmail }),
    });

    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const errJson = await res.json();
        if (errJson?.detail) detail = errJson.detail;
      } catch {
        // ignore JSON parse error
      }
      throw new Error(detail);
    }

    return res.json();
  }

  async function scanImagesQrPayload(images) {
    const apiUrl = await getSavedApiUrl();
    const res = await fetch(`${apiUrl}/scan-images-qr`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ images: Array.isArray(images) ? images : [] }),
    });

    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const errJson = await res.json();
        if (errJson?.detail) detail = errJson.detail;
      } catch {
        // ignore JSON parse error
      }
      throw new Error(detail);
    }

    return res.json();
  }

  async function fetchImageAsBase64(imageUrl) {
    const res = await fetch(imageUrl, { credentials: "include" });
    if (!res.ok) {
      throw new Error(`Image fetch failed (${res.status})`);
    }
    const buf = await res.arrayBuffer();
    if (buf.byteLength > 5 * 1024 * 1024) {
      throw new Error("Image exceeds 5 MB limit");
    }
    const bytes = new Uint8Array(buf);
    let binary = "";
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary);
  }

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (!message || typeof message !== "object") return false;

    if (message.type === "ANALYZE_EMAIL") {
      const rawEmail = message.rawEmail || message.raw_email || "";
      if (!rawEmail.trim()) {
        sendResponse({ ok: false, error: "Empty email payload." });
        return false;
      }

      analyzeEmailPayload(rawEmail)
        .then((data) => sendResponse({ ok: true, data }))
        .catch((err) =>
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : String(err),
          })
        );
      return true; // keep message channel open for async sendResponse
    }

    if (message.type === "SCAN_IMAGES_QR") {
      const images = Array.isArray(message.images) ? message.images : [];
      if (images.length === 0) {
        sendResponse({ ok: true, data: { results: [] } });
        return false;
      }

      scanImagesQrPayload(images)
        .then((data) => sendResponse({ ok: true, data }))
        .catch((err) =>
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : String(err),
          })
        );
      return true;
    }

    if (message.type === "FETCH_IMAGE_B64") {
      const url = String(message.url || "");
      if (!url) {
        sendResponse({ ok: false, error: "Missing image URL." });
        return false;
      }

      fetchImageAsBase64(url)
        .then((data_b64) => sendResponse({ ok: true, data_b64 }))
        .catch((err) =>
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : String(err),
          })
        );
      return true;
    }

    if (message.type === "OPEN_WORKBENCH") {
      getSavedApiUrl().then((apiUrl) => {
        let workbenchUrl = "http://localhost:3000";
        try {
          const parsed = new URL(apiUrl);
          workbenchUrl = `${parsed.protocol}//${parsed.hostname}:3000`;
        } catch {
          // fallback to localhost:3000
        }
        chrome.tabs.create({ url: workbenchUrl });
        sendResponse({ ok: true });
      });
      return true;
    }

    return false;
  });
})();
