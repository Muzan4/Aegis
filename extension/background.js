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
