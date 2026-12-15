"use client";

import type { AnalysisResponse } from "@/types/analysis";

interface ForensicReportPdfProps {
  analysis: AnalysisResponse;
}

export function ForensicReportPdf({ analysis }: ForensicReportPdfProps) {
  const { summary, headers, urls, nlp, rules, decloak } = analysis;
  const { authentication, hops } = headers.forensics;

  const decloakTotal =
    decloak.zero_width_count +
    decloak.hidden_css_snippets.length +
    decloak.tracking_pixels.length +
    decloak.suspicious_tags.length;

  return (
    <div id="print-forensic-dossier" className="p-6 text-[#181715]">
      {/* Top Masthead */}
      <header className="mb-5 border-t-2 border-[#181715] border-b border-[#D5CFC3] py-4">
        <div className="flex items-start justify-between gap-4">
          <div>
            <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-[#6B665E]">
              AEGIS // EMAIL FORENSIC DOSSIER
            </p>
            <h1 className="mt-1 font-editorial text-2xl font-medium leading-tight text-[#181715]">
              {headers.subject || "(No Subject)"}
            </h1>
            <p className="mt-1 font-mono text-[11px] text-[#4A463F]">
              Case Ref: {analysis.sample_name || "raw_submission"} · PS 01 Local Analysis
            </p>
          </div>
          <div className="shrink-0 text-right font-mono">
            <div className="text-3xl font-semibold tabular-nums text-[#181715]">
              {summary.score} / 100
            </div>
            <div className="mt-0.5 text-[11px] font-semibold uppercase tracking-wider text-[#4A463F]">
              Verdict: {summary.risk_band} Risk
            </div>
          </div>
        </div>
      </header>

      {/* Chain-of-Custody Box */}
      <div className="mb-5 break-inside-avoid rounded border border-[#D5CFC3] bg-[#FAF8F4] p-3 font-mono text-[11px] text-[#181715]">
        <div className="break-all">
          <strong className="text-[#6B665E]">SHA-256:</strong> {analysis.sha256}
        </div>
        <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-[#4A463F]">
          <span>
            <strong className="text-[#6B665E]">Analyzed (UTC):</strong>{" "}
            {new Date(analysis.analyzed_at).toUTCString()}
          </span>
          <span>
            <strong className="text-[#6B665E]">Source:</strong>{" "}
            {analysis.sample_name || "Direct Upload / Raw Source"}
          </span>
          <span>
            <strong className="text-[#6B665E]">Payload Size:</strong>{" "}
            {analysis.size_bytes.toLocaleString()} bytes
          </span>
        </div>
      </div>

      {/* Executive Summary Strip */}
      <div className="mb-6 grid grid-cols-3 break-inside-avoid border border-[#D5CFC3] text-xs">
        <div className="border-r border-[#D5CFC3] p-3">
          <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#6B665E]">
            Risk Score &amp; Band
          </p>
          <p className="mt-1 font-mono text-sm font-semibold text-[#181715]">
            {summary.score}/100 ({summary.risk_band} Risk)
          </p>
        </div>
        <div className="border-r border-[#D5CFC3] p-3">
          <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#6B665E]">
            Sender &amp; Auth Summary
          </p>
          <p className="mt-1 truncate font-mono text-[11px] text-[#181715]">
            {headers.from || "Unknown"}
          </p>
          <p className="mt-0.5 font-mono text-[10px] text-[#4A463F]">
            SPF: {authentication.spf.status.toUpperCase()} · DKIM:{" "}
            {authentication.dkim.status.toUpperCase()} · DMARC:{" "}
            {authentication.dmarc.status.toUpperCase()}
          </p>
        </div>
        <div className="p-3">
          <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#6B665E]">
            Recommended Action
          </p>
          <p className="mt-1 text-[11px] leading-snug text-[#181715]">
            {summary.next_step}
          </p>
        </div>
      </div>

      {/* 1. Weighted Score Breakdown */}
      <section className="mb-5 break-inside-avoid">
        <h2 className="mb-2 border-b border-[#D5CFC3] pb-1 font-mono text-xs font-semibold uppercase tracking-wider text-[#181715]">
          1. Weighted Score Breakdown ({rules.length} rules)
        </h2>
        {rules.length === 0 ? (
          <p className="text-xs text-[#6B665E]">No risk rules triggered.</p>
        ) : (
          <table className="w-full border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#D5CFC3] text-left font-mono text-[10px] uppercase text-[#6B665E]">
                <th className="py-1.5 pr-3">Category</th>
                <th className="py-1.5 pr-3">Weight</th>
                <th className="py-1.5">Forensic Detail</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((r, i) => (
                <tr key={i} className="border-b border-[#E2DDD5] align-top">
                  <td className="whitespace-nowrap py-1.5 pr-3 font-medium">
                    {r.category}
                  </td>
                  <td className="py-1.5 pr-3 font-mono">+{r.points}</td>
                  <td className="py-1.5 text-[#4A463F]">{r.forensic_detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {/* 2. Chronological SMTP Hop Chain */}
      <section className="mb-5 break-inside-avoid">
        <h2 className="mb-2 border-b border-[#D5CFC3] pb-1 font-mono text-xs font-semibold uppercase tracking-wider text-[#181715]">
          2. Chronological SMTP Hop Chain ({hops.length} hops)
        </h2>
        {hops.length === 0 ? (
          <p className="text-xs text-[#6B665E]">No Received headers present.</p>
        ) : (
          <table className="w-full border-collapse font-mono text-[11px]">
            <thead>
              <tr className="border-b border-[#D5CFC3] text-left text-[10px] uppercase text-[#6B665E]">
                <th className="py-1.5 pr-2">Hop</th>
                <th className="py-1.5 pr-2">From</th>
                <th className="py-1.5 pr-2">By</th>
                <th className="py-1.5 pr-2">Proto</th>
                <th className="py-1.5">Delay</th>
              </tr>
            </thead>
            <tbody>
              {hops.map((h) => (
                <tr key={h.hop_index} className="border-b border-[#E2DDD5] align-top">
                  <td className="py-1.5 pr-2">#{String(h.hop_index).padStart(2, "0")}</td>
                  <td className="break-all py-1.5 pr-2">{h.from_host}</td>
                  <td className="break-all py-1.5 pr-2">{h.by_host}</td>
                  <td className="py-1.5 pr-2">{h.with_protocol}</td>
                  <td className="py-1.5">
                    {h.delay_seconds !== null ? `+${h.delay_seconds}s` : "-"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {/* 3. URL & QR X-Ray Findings */}
      <section className="mb-5 break-inside-avoid">
        <h2 className="mb-2 border-b border-[#D5CFC3] pb-1 font-mono text-xs font-semibold uppercase tracking-wider text-[#181715]">
          3. URL &amp; QR X-Ray Findings ({urls.length})
        </h2>
        {urls.length === 0 ? (
          <p className="text-xs text-[#6B665E]">No URLs or QR links detected.</p>
        ) : (
          <table className="w-full border-collapse font-mono text-[11px]">
            <thead>
              <tr className="border-b border-[#D5CFC3] text-left text-[10px] uppercase text-[#6B665E]">
                <th className="py-1.5 pr-2">Source</th>
                <th className="py-1.5 pr-2">URL / Host</th>
                <th className="py-1.5">Flags</th>
              </tr>
            </thead>
            <tbody>
              {urls.map((u, i) => {
                const flags: string[] = [];
                if (u.display_mismatch) flags.push("DISPLAY MISMATCH");
                if (u.is_punycode || u.has_homoglyphs) flags.push("HOMOGLYPH/PUNYCODE");
                if (u.lookalike_match) {
                  flags.push(
                    `MIMICS ${u.lookalike_match.brand.toUpperCase()} (${Math.round(
                      u.lookalike_match.similarity * 100
                    )}%)`
                  );
                }
                return (
                  <tr key={i} className="border-b border-[#E2DDD5] align-top">
                    <td className="whitespace-nowrap py-1.5 pr-2 uppercase">{u.source}</td>
                    <td className="break-all py-1.5 pr-2">{u.url}</td>
                    <td className="py-1.5 text-[#4A463F]">
                      {flags.length > 0 ? flags.join(", ") : "None"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </section>

      {/* 4. De-Cloak Summary */}
      <section className="mb-5 break-inside-avoid">
        <h2 className="mb-2 border-b border-[#D5CFC3] pb-1 font-mono text-xs font-semibold uppercase tracking-wider text-[#181715]">
          4. De-Cloak Summary ({decloakTotal} signals)
        </h2>
        <div className="grid grid-cols-3 gap-3 border border-[#D5CFC3] p-3 font-mono text-[11px]">
          <div>
            <strong className="text-[#6B665E]">Zero-Width Chars:</strong>{" "}
            {decloak.zero_width_count}
          </div>
          <div>
            <strong className="text-[#6B665E]">Hidden CSS Blocks:</strong>{" "}
            {decloak.hidden_css_snippets.length}
          </div>
          <div>
            <strong className="text-[#6B665E]">Pixels / Tags:</strong>{" "}
            {decloak.tracking_pixels.length + decloak.suspicious_tags.length}
          </div>
        </div>
      </section>

      {/* 5. Flagged Social-Engineering Excerpts */}
      <section className="mb-6 break-inside-avoid">
        <h2 className="mb-2 border-b border-[#D5CFC3] pb-1 font-mono text-xs font-semibold uppercase tracking-wider text-[#181715]">
          5. Flagged Social-Engineering Excerpts ({nlp.spans.length})
        </h2>
        {nlp.spans.length === 0 ? (
          <p className="text-xs text-[#6B665E]">No social-engineering spans flagged.</p>
        ) : (
          <ul className="space-y-1.5 text-xs">
            {nlp.spans.map((s, i) => (
              <li key={i} className="border-b border-[#E2DDD5] pb-1.5">
                <span className="font-mono text-[11px] font-semibold">
                  [{s.tactic} · {Math.round(s.confidence * 100)}%]
                </span>{" "}
                &ldquo;{s.text}&rdquo; —{" "}
                <span className="text-[#4A463F]">{s.reason}</span>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* Footer */}
      <footer className="border-t border-[#D5CFC3] pt-3 text-center font-mono text-[10px] text-[#6B665E]">
        Generated 100% locally by Aegis · Read-only forensic analysis · Benign analysis
      </footer>
    </div>
  );
}
