"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  EyeOff,
  FileCode2,
  Link2,
  QrCode,
  ScanEye,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import type { AnalysisResponse, AuthMechanism, UrlFinding } from "@/types/analysis";
import { BodyHeatmap } from "@/components/BodyHeatmap";
import GooeyNav from "@/components/GooeyNav";

interface ForensicViewProps {
  analysis: AnalysisResponse;
}

const CRITICAL_HEADERS = new Set([
  "authentication-results",
  "received-spf",
  "dkim-signature",
  "reply-to",
  "return-path",
]);

function AuthBentoCard({ name, auth }: { name: string; auth: AuthMechanism }) {
  const status = auth.status.toLowerCase();
  const isPass = status === "pass";
  const isFail = status === "fail" || status === "softfail";

  const dotColor = isPass
    ? "bg-emerald-400"
    : isFail
    ? "bg-rose-400"
    : "bg-amber-400";

  const statusPill = isPass
    ? "border-emerald-500/35 bg-emerald-500/15 text-emerald-300"
    : isFail
    ? "border-rose-500/35 bg-rose-500/15 text-rose-300"
    : "border-amber-500/35 bg-amber-500/15 text-amber-300";

  return (
    <div className="flex flex-col justify-between gap-3 rounded-xl border border-[#232A3B] bg-[#080B11]/85 p-4">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className={`h-2 w-2 rounded-full ${dotColor}`} />
          <span className="font-mono text-xs font-semibold uppercase tracking-wider text-[#F1F5F9]">
            {name}
          </span>
        </div>
        <span
          className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold uppercase ${statusPill}`}
        >
          {isPass ? (
            <ShieldCheck className="h-3 w-3" />
          ) : isFail ? (
            <ShieldX className="h-3 w-3" />
          ) : (
            <AlertTriangle className="h-3 w-3" />
          )}
          {status}
        </span>
      </div>

      <div className="min-w-0">
        <p className="font-mono text-[10px] uppercase tracking-wider text-[#94A3B8]">
          Authenticated Domain
        </p>
        <p
          className="mt-0.5 truncate font-mono text-xs text-[#F1F5F9]"
          title={auth.domain || "(none)"}
        >
          {auth.domain || "(none)"}
        </p>
      </div>

      <div className="flex items-center justify-between border-t border-[#232A3B] pt-2.5">
        <span className="text-[11px] text-[#94A3B8]">Domain Alignment</span>
        <span
          className={`rounded px-2 py-0.5 font-mono text-[10px] font-semibold ${
            auth.aligned
              ? "border border-emerald-500/35 bg-emerald-500/15 text-emerald-300"
              : "border border-amber-500/35 bg-amber-500/15 text-amber-300"
          }`}
        >
          {auth.aligned ? "ALIGNED" : "UNALIGNED"}
        </span>
      </div>
    </div>
  );
}

function HomoglyphLoupe({
  host,
  indices,
}: {
  host: string;
  indices: number[];
}) {
  if (!host) return <span className="font-mono text-xs text-[#94A3B8]">(unknown)</span>;
  const diffSet = new Set(indices);

  if (diffSet.size === 0) {
    return (
      <span className="break-all font-mono text-sm font-medium text-[#F1F5F9]">
        {host}
      </span>
    );
  }

  return (
    <div className="inline-flex flex-wrap gap-0.5 font-mono text-sm">
      {host.split("").map((ch, idx) => {
        const isSpoof = diffSet.has(idx);
        return (
          <span
            key={idx}
            title={
              isSpoof
                ? `Suspicious / spoofed character at position ${idx + 1}`
                : undefined
            }
            className={`inline-flex flex-col items-center rounded border px-1 py-0.5 leading-none ${
              isSpoof
                ? "border-rose-400/60 bg-rose-500/20 font-bold text-rose-200"
                : "border-[#2A3244] bg-[#141925] text-[#F1F5F9]"
            }`}
          >
            <span>{ch}</span>
            {isSpoof && (
              <span className="mt-0.5 text-[8px] font-semibold uppercase text-rose-300">
                !
              </span>
            )}
          </span>
        );
      })}
    </div>
  );
}

function UrlEvidenceCard({ finding }: { finding: UrlFinding }) {
  const mergedIndices = Array.from(
    new Set([
      ...(finding.highlight_indices || []),
      ...(finding.lookalike_match?.diff_indices || []),
    ])
  );
  const hasAlert =
    finding.display_mismatch ||
    finding.is_punycode ||
    finding.has_homoglyphs ||
    Boolean(finding.lookalike_match);

  return (
    <div className="space-y-3 rounded-xl border border-[#232A3B] bg-[#080B11]/85 p-5">
      {/* Top Badge Row */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {finding.source === "qr_code" && (
            <span className="inline-flex items-center gap-1 rounded-full border border-blue-500/40 bg-blue-500/15 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-blue-300">
              <QrCode className="h-3 w-3" />
              QR-SOURCED
            </span>
          )}
          {finding.display_mismatch && (
            <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-rose-300">
              <AlertTriangle className="h-3 w-3" />
              DISPLAY MISMATCH
            </span>
          )}
          {(finding.is_punycode || finding.has_homoglyphs) && (
            <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-rose-300">
              <ShieldAlert className="h-3 w-3" />
              HOMOGLYPH / PUNYCODE
            </span>
          )}
          {finding.lookalike_match && (
            <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-amber-300">
              MIMICS {finding.lookalike_match.brand.toUpperCase()} (
              {Math.round(finding.lookalike_match.similarity * 100)}%)
            </span>
          )}
          {!hasAlert && finding.source !== "qr_code" && (
            <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/35 bg-emerald-500/15 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-emerald-300">
              <ShieldCheck className="h-3 w-3" />
              NO SPOOFING SIGNALS
            </span>
          )}
        </div>

        <span className="rounded border border-[#2A3244] bg-[#141925] px-2 py-0.5 font-mono text-[10px] uppercase text-[#94A3B8]">
          source: {finding.source}
        </span>
      </div>

      {/* Side-by-Side Comparison Well */}
      <div className="grid grid-cols-1 items-center gap-3 md:grid-cols-[1fr_auto_1fr]">
        <div className="rounded-lg border border-[#232A3B] bg-[#0E121B] p-3">
          <div className="mb-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#94A3B8]">
            What the user sees
          </div>
          <div className="break-all font-mono text-xs text-[#F1F5F9]">
            {finding.source === "qr_code" && !finding.display_text
              ? "(Embedded inside QR code image)"
              : finding.display_text || "(none)"}
          </div>
        </div>

        {/* Center Bridge */}
        <div className="flex justify-center">
          <div
            className={`flex h-8 w-8 items-center justify-center rounded-full border font-mono text-xs font-bold ${
              finding.display_mismatch
                ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                : "border-[#2A3244] bg-[#141925] text-[#CBD5E1]"
            }`}
            title={
              finding.display_mismatch
                ? "Display text does not match actual destination"
                : "Destination link"
            }
          >
            {finding.display_mismatch ? "≠" : <ArrowRight className="h-3.5 w-3.5" />}
          </div>
        </div>

        <div className="space-y-1.5 rounded-lg border border-[#232A3B] bg-[#0E121B] p-3">
          <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#94A3B8]">
            Real destination host (X-Ray)
          </div>
          <HomoglyphLoupe host={finding.host} indices={mergedIndices} />
          <div className="break-all font-mono text-[11px] text-[#94A3B8]">
            {finding.url}
          </div>
        </div>
      </div>

      {/* Redirect Chain (if present) */}
      {finding.redirect_chain && finding.redirect_chain.length > 0 && (
        <div className="space-y-2 rounded-lg border border-[#232A3B] bg-[#0E121B] p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#CBD5E1]">
              Redirect Chain ({finding.redirect_chain.length})
            </span>
            <span className="rounded-full border border-[#2A3244] bg-[#141925] px-2 py-0.5 font-mono text-[10px] text-[#94A3B8]">
              HEAD-only · Never visited
            </span>
          </div>
          <ul className="space-y-1 font-mono text-[11px] text-[#CBD5E1]">
            {finding.redirect_chain.map((step, i) => (
              <li key={i} className="flex items-start gap-2 break-all">
                <span className="shrink-0 text-[#94A3B8]">↳</span>
                <span className="shrink-0 rounded bg-[#1A2030] px-1.5 py-0.5 text-[10px] font-semibold text-[#F1F5F9]">
                  {step.status}
                </span>
                <span>{step.url}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Plain-English "Trick Explained" Line */}
      {hasAlert && (
        <div className="rounded-lg border border-white/10 bg-[#161B26]/80 px-3.5 py-2.5 text-xs leading-relaxed text-slate-300">
          <strong className="font-semibold text-slate-100">Trick explained: </strong>
          {finding.lookalike_match
            ? `Lookalike trick — alters characters in '${finding.lookalike_match.brand}' (${finding.lookalike_match.brand_domain}) to imitate the real website.`
            : finding.is_punycode || finding.has_homoglyphs
            ? "Homoglyph / Punycode trick — uses lookalike Unicode characters to disguise the real domain name."
            : finding.display_mismatch
            ? "Destination mismatch — the visible link text shows one domain, while clicking takes you somewhere else."
            : finding.source === "qr_code"
            ? "QR code disguise — embeds a web link inside an image so standard email link scanners miss it."
            : "Suspicious URL pattern detected."}
        </div>
      )}
    </div>
  );
}

export function ForensicView({ analysis }: ForensicViewProps) {
  const [decloakEnabled, setDecloakEnabled] = useState(true);
  const [sideBySideCompare, setSideBySideCompare] = useState(false);
  const [headersOpen, setHeadersOpen] = useState(false);
  const [headerQuery, setHeaderQuery] = useState("");
  const [headersCopied, setHeadersCopied] = useState(false);
  const [activeNavIndex, setActiveNavIndex] = useState(0);
  const scrollLockUntilRef = useRef(0);

  const { forensics } = analysis.headers;
  const { authentication, hops } = forensics;

  const authIssueCount =
    (authentication.spf.status.toLowerCase() !== "pass" ? 1 : 0) +
    (authentication.dkim.status.toLowerCase() !== "pass" ? 1 : 0) +
    (authentication.dmarc.status.toLowerCase() !== "pass" ? 1 : 0) +
    (forensics.reply_to_mismatch ? 1 : 0) +
    (forensics.return_path_mismatch ? 1 : 0);

  const urlIssueCount = analysis.urls.filter(
    (u) =>
      u.display_mismatch ||
      u.is_punycode ||
      u.has_homoglyphs ||
      Boolean(u.lookalike_match) ||
      u.source === "qr_code"
  ).length;

  const decloakSignals =
    analysis.decloak.zero_width_count +
    analysis.decloak.hidden_css_snippets.length +
    analysis.decloak.tracking_pixels.length +
    analysis.decloak.suspicious_tags.length;

  const filteredHeaders = useMemo(() => {
    const q = headerQuery.trim().toLowerCase();
    if (!q) return analysis.headers.all;
    return analysis.headers.all.filter(
      ([k, v]) => k.toLowerCase().includes(q) || v.toLowerCase().includes(q)
    );
  }, [analysis.headers.all, headerQuery]);

  const copyAllHeaders = async () => {
    try {
      const text = analysis.headers.all.map(([k, v]) => `${k}: ${v}`).join("\n");
      await navigator.clipboard.writeText(text);
      setHeadersCopied(true);
      setTimeout(() => setHeadersCopied(false), 2000);
    } catch {
      // Clipboard unavailable
    }
  };

  const jumpItems = [
    {
      id: "forensic-auth",
      label: "01 Auth & Hops",
      count: authIssueCount,
      alert: authIssueCount > 0,
    },
    {
      id: "forensic-urls",
      label: "02 URL X-Ray",
      count: urlIssueCount,
      alert: urlIssueCount > 0,
    },
    {
      id: "forensic-decloak",
      label: "03 De-Cloak",
      count: decloakSignals,
      alert: decloakSignals > 0,
    },
    {
      id: "forensic-heatmap",
      label: "04 AI Heatmap",
      count: analysis.nlp.spans.length,
      alert: analysis.nlp.spans.length > 0,
    },
    {
      id: "forensic-headers",
      label: "05 Raw Headers",
      count: analysis.headers.all.length,
      alert: false,
    },
  ];

  const nlpPercent = Math.round(analysis.nlp.phishing_probability * 100);

  useEffect(() => {
    const ids = [
      "forensic-auth",
      "forensic-urls",
      "forensic-decloak",
      "forensic-heatmap",
      "forensic-headers",
    ];
    const observer = new IntersectionObserver(
      (entries) => {
        if (Date.now() < scrollLockUntilRef.current) return;
        const visible = entries
          .filter((e) => e.isIntersecting)
          .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible.length > 0) {
          const idx = ids.indexOf(visible[0].target.id);
          if (idx !== -1) setActiveNavIndex(idx);
        }
      },
      { rootMargin: "-180px 0px -55% 0px", threshold: 0.05 }
    );

    ids.forEach((id) => {
      const el = document.getElementById(id);
      if (el) observer.observe(el);
    });

    return () => observer.disconnect();
  }, []);

  const gooeyItems = jumpItems.map((item) => ({
    label: item.label,
    href: `#${item.id}`,
    icon: (
      <span
        className={`rounded-full border px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums leading-none ${
          item.alert
            ? "border-rose-400/50 bg-rose-500/20 text-rose-300"
            : "border-current/20 bg-current/10 opacity-80"
        }`}
      >
        {item.count}
      </span>
    ),
  }));

  return (
    <div className="space-y-6">
      {/* Sticky Horizontal Section Jump-Nav Bar (GooeyNav) */}
      <div className="sticky top-[108px] z-20 flex justify-center py-2">
        <GooeyNav
          items={gooeyItems}
          activeIndex={activeNavIndex}
          onChange={(index) => {
            setActiveNavIndex(index);
            scrollLockUntilRef.current = Date.now() + 750;
            const targetId = jumpItems[index]?.id;
            if (targetId) {
              document
                .getElementById(targetId)
                ?.scrollIntoView({ behavior: "smooth" });
            }
          }}
          theme="dark"
          color="#F1F5F9"
          activeTextColor="#07090E"
          colors={[]}
          size="sm"
          frame={true}
          particleCount={15}
          spread={56}
          animationTime={600}
          timeVariance={300}
          gooeyness={0.5}
          wobble={0.5}
          hoverEffect={true}
          className="font-mono"
        />
      </div>

      {/* 01. Authentication & SMTP Hop Timeline */}
      <section
        id="forensic-auth"
        className="scroll-mt-44 space-y-4 rounded-2xl border border-white/10 bg-[#0D1117]/[0.92] p-6 backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_8px_32px_rgba(0,0,0,0.45)]"
      >
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Server className="h-4 w-4 text-[#94A3B8]" />
              <h3 className="text-base font-semibold text-[#F1F5F9]">
                01 · Authentication &amp; SMTP Hop Timeline
              </h3>
            </div>
            <p className="text-xs text-slate-400">
              Checks cryptographic server signatures (SPF/DKIM/DMARC) and traces every mail server this message passed through.
            </p>
          </div>
          <span className="font-mono text-xs text-[#94A3B8]">
            {hops.length} relay hop{hops.length === 1 ? "" : "s"} traced
          </span>
        </div>

        {/* Identity Mismatch Alert Strip */}
        {(forensics.reply_to_mismatch || forensics.return_path_mismatch) && (
          <div className="space-y-2">
            {forensics.reply_to_mismatch && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/30 bg-[#180E12]/[0.95] px-4 py-3 font-mono text-xs text-rose-200">
                <div className="flex flex-wrap items-center gap-2">
                  <span>
                    From: <strong className="text-white">{forensics.from_domain || "(unknown)"}</strong>
                  </span>
                  <span className="font-bold text-rose-400">≠</span>
                  <span>
                    Reply-To: <strong className="text-white">{forensics.reply_to_domain || "(unknown)"}</strong>
                  </span>
                </div>
                <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-500/20 px-2.5 py-0.5 text-[10px] font-semibold text-rose-200">
                  <ShieldAlert className="h-3 w-3" />
                  MISMATCH
                </span>
              </div>
            )}
            {forensics.return_path_mismatch && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-500/30 bg-[#17120B]/[0.95] px-4 py-3 font-mono text-xs text-amber-200">
                <div className="flex flex-wrap items-center gap-2">
                  <span>
                    From: <strong className="text-white">{forensics.from_domain || "(unknown)"}</strong>
                  </span>
                  <span className="font-bold text-amber-400">≠</span>
                  <span>
                    Return-Path: <strong className="text-white">{forensics.return_path_domain || "(unknown)"}</strong>
                  </span>
                </div>
                <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/20 px-2.5 py-0.5 text-[10px] font-semibold text-amber-200">
                  <AlertTriangle className="h-3 w-3" />
                  MISMATCH
                </span>
              </div>
            )}
          </div>
        )}

        {/* 3-Column SPF / DKIM / DMARC Bento Cards */}
        <div className="grid gap-3 md:grid-cols-3">
          <AuthBentoCard name="SPF" auth={authentication.spf} />
          <AuthBentoCard name="DKIM" auth={authentication.dkim} />
          <AuthBentoCard name="DMARC" auth={authentication.dmarc} />
        </div>

        {/* Visual SMTP Hop Timeline (Transit-Rail Schematic) */}
        {hops.length === 0 ? (
          <p className="rounded-xl border border-[#232A3B] bg-[#080B11] p-4 text-xs text-[#94A3B8]">
            No <code className="font-mono text-[#F1F5F9]">Received</code> headers found to reconstruct an SMTP relay timeline.
          </p>
        ) : (
          <div className="overflow-x-auto pb-2">
            <div className="flex min-w-max items-center py-1">
              {hops.map((hop, idx) => {
                const suspiciousDelay =
                  hop.delay_seconds !== null && hop.delay_seconds >= 30;
                return (
                  <div key={hop.hop_index} className="flex items-center">
                    <div className="w-64 space-y-2 rounded-xl border border-[#232A3B] bg-[#080B11]/85 p-4">
                      <div className="flex items-center justify-between">
                        <span className="inline-flex h-6 w-6 items-center justify-center rounded-full bg-[#F1F5F9] font-mono text-[11px] font-semibold text-[#07090E]">
                          {String(hop.hop_index).padStart(2, "0")}
                        </span>
                        <span className="rounded border border-[#2A3244] bg-[#141925] px-2 py-0.5 font-mono text-[10px] text-[#CBD5E1]">
                          {hop.with_protocol}
                        </span>
                      </div>

                      <div className="space-y-1 font-mono text-[11px]">
                        <div className="text-[#94A3B8]">
                          <span className="text-[10px] uppercase">FROM </span>
                          <span className="break-all text-[#F1F5F9]">{hop.from_host}</span>
                        </div>
                        <div className="text-[#94A3B8]">
                          <span className="text-[10px] uppercase">BY </span>
                          <span className="break-all text-[#F1F5F9]">{hop.by_host}</span>
                        </div>
                      </div>

                      <div className="border-t border-[#232A3B] pt-2 font-mono text-[10px] text-[#94A3B8]">
                        {hop.timestamp
                          ? new Date(hop.timestamp).toUTCString()
                          : "No timestamp"}
                      </div>
                    </div>

                    {/* Dashed Transit Rail + Inter-hop Delay Pill */}
                    {idx < hops.length - 1 && (
                      <div className="relative flex w-20 shrink-0 items-center justify-center">
                        <div className="w-full border-t-2 border-dashed border-[#2E374D]" />
                        {hops[idx + 1]?.delay_seconds !== null && (
                          <span
                            className={`absolute inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                              suspiciousDelay ||
                              (hops[idx + 1]?.delay_seconds ?? 0) >= 30
                                ? "border-amber-500/40 bg-amber-500/20 text-amber-300"
                                : "border-[#2A3244] bg-[#141925] text-[#CBD5E1]"
                            }`}
                          >
                            <Clock className="h-2.5 w-2.5" />+
                            {hops[idx + 1].delay_seconds}s
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </section>

      {/* 02. URL X-Ray */}
      <section
        id="forensic-urls"
        className="scroll-mt-44 space-y-4 rounded-2xl border border-white/10 bg-[#0D1117]/[0.92] p-6 backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_8px_32px_rgba(0,0,0,0.45)]"
      >
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Link2 className="h-4 w-4 text-[#94A3B8]" />
              <h3 className="text-base font-semibold text-[#F1F5F9]">
                02 · URL &amp; QR X-Ray ({analysis.urls.length})
              </h3>
            </div>
            <p className="text-xs text-slate-400">
              Compares what a link or QR code pretends to be against the real destination domain—without ever opening it.
            </p>
          </div>
          <span className="font-mono text-xs text-[#94A3B8]">
            Crimson letter tiles mark homoglyph or spoofed character diffs
          </span>
        </div>

        {analysis.urls.length === 0 ? (
          <p className="rounded-xl border border-[#232A3B] bg-[#080B11] p-4 text-xs text-[#94A3B8]">
            Zero URLs or QR-encoded links detected in this email.
          </p>
        ) : (
          <div className="space-y-3">
            {analysis.urls.map((u, idx) => (
              <UrlEvidenceCard key={`${u.url}-${idx}`} finding={u} />
            ))}
          </div>
        )}
      </section>

      {/* 03. De-Cloak X-Ray (Interactive Dark-Room Chamber) */}
      <section
        id="forensic-decloak"
        className={`scroll-mt-44 space-y-4 rounded-2xl border p-6 backdrop-blur-xl transition-colors duration-300 ${
          decloakEnabled
            ? "border-[#2563EB]/60 bg-[#05070C]/[0.96] text-[#F1F5F9] shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_0_40px_rgba(37,99,235,0.12)]"
            : "border-white/10 bg-[#0D1117]/[0.92] text-[#F1F5F9] shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_8px_32px_rgba(0,0,0,0.45)]"
        }`}
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2.5">
              <ScanEye
                className={`h-4 w-4 ${
                  decloakEnabled ? "text-[#60A5FA]" : "text-[#94A3B8]"
                }`}
              />
              <h3 className="text-base font-semibold">03 · De-Cloak X-Ray</h3>
              <span className="rounded-full border border-[#2A3244] bg-[#141925] px-2.5 py-0.5 font-mono text-xs tabular-nums text-[#94A3B8]">
                {decloakSignals} hidden signal{decloakSignals === 1 ? "" : "s"}
              </span>
            </div>
            <p className="text-xs text-slate-400">
              Reveals invisible characters, hidden CSS text, and 1×1 spy pixels concealed inside the email code.
            </p>
          </div>

          {/* Industrial Toggle Switch */}
          <button
            type="button"
            onClick={() => setDecloakEnabled((prev) => !prev)}
            aria-pressed={decloakEnabled}
            className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-1.5 font-mono text-xs font-semibold transition ${
              decloakEnabled
                ? "border-[#2563EB] bg-[#141C2F] text-[#F1F5F9]"
                : "border-[#2A3244] bg-[#141925] text-[#CBD5E1] hover:bg-[#1E2536]"
            }`}
          >
            <span
              className={`h-2 w-2 rounded-full transition ${
                decloakEnabled
                  ? "bg-[#60A5FA] shadow-[0_0_8px_#60A5FA]"
                  : "bg-[#475569]"
              }`}
            />
            <EyeOff className="h-3.5 w-3.5" />
            {decloakEnabled ? "X-RAY CHAMBER: ON" : "X-RAY CHAMBER: OFF"}
          </button>
        </div>

        {decloakEnabled ? (
          <div className="grid gap-3 md:grid-cols-3">
            {/* 1. Zero-Width Characters */}
            <div className="space-y-2 rounded-xl border border-[#1E2A42] bg-[#0B101B] p-4">
              <div className="font-mono text-xs font-medium text-[#94A3B8]">
                Zero-Width Characters
              </div>
              <div className="font-mono text-3xl font-semibold tabular-nums text-[#F1F5F9]">
                {analysis.decloak.zero_width_count}
              </div>
              {analysis.decloak.zero_width_types.length > 0 ? (
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {analysis.decloak.zero_width_types.map((t, i) => (
                    <span
                      key={i}
                      className="rounded border border-amber-400/40 bg-amber-400/15 px-1.5 py-0.5 font-mono text-[11px] text-amber-300"
                    >
                      {t}
                    </span>
                  ))}
                </div>
              ) : (
                <p className="font-mono text-[11px] text-[#94A3B8]">None detected</p>
              )}
            </div>

            {/* 2. Hidden CSS Text Blocks */}
            <div className="space-y-2 rounded-xl border border-[#1E2A42] bg-[#0B101B] p-4">
              <div className="font-mono text-xs font-medium text-[#94A3B8]">
                Hidden CSS Text Blocks
              </div>
              <div className="font-mono text-3xl font-semibold tabular-nums text-[#F1F5F9]">
                {analysis.decloak.hidden_css_snippets.length}
              </div>
              {analysis.decloak.hidden_css_snippets.length > 0 ? (
                <ul className="space-y-1.5 pt-1">
                  {analysis.decloak.hidden_css_snippets.map((h, i) => (
                    <li
                      key={i}
                      className="rounded-lg border border-dashed border-rose-500/50 bg-rose-950/30 p-2 font-mono text-[11px] text-rose-200"
                    >
                      <span className="mr-1.5 rounded bg-rose-500/30 px-1 py-0.5 text-[10px] font-semibold text-rose-300">
                        [{h.technique}]
                      </span>
                      {h.text}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="font-mono text-[11px] text-[#94A3B8]">None detected</p>
              )}
            </div>

            {/* 3. 1x1 Tracking Pixels & Static Scripts */}
            <div className="space-y-2 rounded-xl border border-[#1E2A42] bg-[#0B101B] p-4">
              <div className="font-mono text-xs font-medium text-[#94A3B8]">
                1×1 Tracking Pixels &amp; Scripts
              </div>
              <div className="font-mono text-3xl font-semibold tabular-nums text-[#F1F5F9]">
                {analysis.decloak.tracking_pixels.length +
                  analysis.decloak.suspicious_tags.length}
              </div>
              {analysis.decloak.tracking_pixels.map((px, i) => (
                <p
                  key={`px-${i}`}
                  className="truncate rounded border border-[#1E2A42] bg-[#05070C] px-2 py-1 font-mono text-[11px] text-[#60A5FA]"
                  title={px.src}
                >
                  Pixel: {px.src || "(inline)"}
                </p>
              ))}
              {analysis.decloak.suspicious_tags.map((t, i) => (
                <p
                  key={`tag-${i}`}
                  className="truncate rounded border border-rose-500/40 bg-rose-950/30 px-2 py-1 font-mono text-[11px] text-rose-300"
                >
                  &lt;{t.tag}&gt; in {t.location}
                </p>
              ))}
              {analysis.decloak.tracking_pixels.length === 0 &&
                analysis.decloak.suspicious_tags.length === 0 && (
                  <p className="font-mono text-[11px] text-[#94A3B8]">None detected</p>
                )}
            </div>
          </div>
        ) : (
          <p className="rounded-xl border border-[#232A3B] bg-[#080B11] p-4 text-xs text-[#94A3B8]">
            X-Ray Chamber is OFF. Toggle it ON to inspect hidden CSS blocks, zero-width obfuscation, and tracking pixels.
          </p>
        )}
      </section>

      {/* 04. Inline Manipulation Heatmap */}
      <section
        id="forensic-heatmap"
        className="scroll-mt-44 space-y-4 overflow-visible rounded-2xl border border-white/10 bg-[#0D1117]/[0.92] p-6 backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_8px_32px_rgba(0,0,0,0.45)]"
      >
        {/* Intelligence Header Bar */}
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="space-y-1">
            <h3 className="text-base font-semibold text-[#F1F5F9]">
              04 · Inline Manipulation Heatmap
            </h3>
            <p className="text-xs text-slate-400">
              Highlights sentences that use psychological pressure (urgency, authority, secrecy, or payment demands).
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => setSideBySideCompare((prev) => !prev)}
              aria-pressed={sideBySideCompare}
              className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 font-mono text-[11px] font-medium transition ${
                sideBySideCompare
                  ? "border-blue-400/50 bg-blue-500/15 text-blue-200"
                  : "border-[#232A3B] bg-[#080B11] text-slate-300 hover:border-white/20 hover:text-white"
              }`}
            >
              Side-by-Side Compare
            </button>

            <div className="flex items-center gap-2.5 rounded-xl border border-[#232A3B] bg-[#080B11] px-3 py-1.5">
              <span className="font-mono text-[11px] text-[#94A3B8]">
                DistilBERT Score
              </span>
              <div className="h-2 w-24 overflow-hidden rounded-full bg-[#1A2030]">
                <div
                  className={`h-full rounded-full transition-all duration-500 ${
                    nlpPercent >= 70
                      ? "bg-rose-400"
                      : nlpPercent >= 40
                      ? "bg-amber-400"
                      : "bg-emerald-400"
                  }`}
                  style={{ width: `${nlpPercent}%` }}
                />
              </div>
              <span className="font-mono text-xs font-semibold tabular-nums text-[#F1F5F9]">
                {nlpPercent}%
              </span>
            </div>

            <span className="rounded-lg border border-[#232A3B] bg-[#080B11] px-2.5 py-1.5 font-mono text-[11px] font-medium text-[#CBD5E1]">
              {analysis.nlp.model_loaded
                ? "Local DistilBERT Active"
                : "Heuristic Mode"}
            </span>
          </div>
        </div>

        {sideBySideCompare ? (
          <div className="grid gap-4 lg:grid-cols-2 overflow-visible">
            <div className="space-y-2">
              <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                What Your Email App Shows
              </div>
              <div className="rounded-xl border border-[#232A3B] bg-[#080B11]/90 p-5 font-mono text-xs leading-7 text-slate-300 whitespace-pre-wrap break-words">
                {analysis.body.decloaked_text || analysis.body.plain_text || "(No plain text view)"}
              </div>
            </div>
            <div className="space-y-2 overflow-visible">
              <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-blue-300">
                What&apos;s Hidden Inside (X-Ray Unmasked)
              </div>
              <BodyHeatmap
                text={
                  analysis.decloak.zero_width_count > 0 && analysis.body.plain_text
                    ? analysis.body.plain_text
                    : analysis.body.decloaked_text
                }
                spans={analysis.nlp.spans}
                tacticCounts={analysis.nlp.tactic_counts}
                decloakEnabled={true}
                hiddenCssSnippets={analysis.decloak.hidden_css_snippets}
                trackingPixels={analysis.decloak.tracking_pixels}
              />
            </div>
          </div>
        ) : (
          <BodyHeatmap
            text={
              decloakEnabled
                ? analysis.decloak.zero_width_count > 0 && analysis.body.plain_text
                  ? analysis.body.plain_text
                  : analysis.body.decloaked_text
                : analysis.body.decloaked_text || analysis.body.plain_text
            }
            spans={analysis.nlp.spans}
            tacticCounts={analysis.nlp.tactic_counts}
            decloakEnabled={decloakEnabled}
            hiddenCssSnippets={analysis.decloak.hidden_css_snippets}
            trackingPixels={analysis.decloak.tracking_pixels}
          />
        )}
      </section>

      {/* 05. Collapsible Raw Email Headers */}
      <section
        id="forensic-headers"
        className="scroll-mt-44 overflow-hidden rounded-2xl border border-white/10 bg-[#0D1117]/[0.92] backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_8px_32px_rgba(0,0,0,0.45)]"
      >
        <button
          type="button"
          onClick={() => setHeadersOpen((prev) => !prev)}
          className="flex w-full items-center justify-between px-6 py-4 text-left transition hover:bg-white/5"
        >
          <div className="space-y-0.5">
            <div className="flex items-center gap-2.5">
              <FileCode2 className="h-4 w-4 text-[#94A3B8]" />
              <span className="text-base font-semibold text-[#F1F5F9]">
                05 · Raw Email Headers
              </span>
              <span className="rounded-full border border-[#2A3244] bg-[#141925] px-2.5 py-0.5 font-mono text-xs tabular-nums text-[#94A3B8]">
                {analysis.headers.all.length} fields
              </span>
            </div>
            <p className="pl-6 text-xs text-slate-400">
              Full technical routing envelope recorded by mail servers.
            </p>
          </div>
          {headersOpen ? (
            <ChevronDown className="h-4 w-4 text-[#94A3B8]" />
          ) : (
            <ChevronRight className="h-4 w-4 text-[#94A3B8]" />
          )}
        </button>

        {headersOpen && (
          <div className="space-y-3 border-t border-[#232A3B] p-6">
            {/* Inline Search & Copy All */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="relative min-w-[220px] max-w-sm flex-1">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#94A3B8]" />
                <input
                  type="text"
                  value={headerQuery}
                  onChange={(e) => setHeaderQuery(e.target.value)}
                  placeholder="Filter headers..."
                  className="w-full rounded-lg border border-[#2A3244] bg-[#080B11] py-1.5 pl-8 pr-3 font-mono text-xs text-[#F1F5F9] placeholder:text-[#64748B] focus:border-[#60A5FA] focus:outline-none"
                />
              </div>

              <button
                type="button"
                onClick={copyAllHeaders}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 font-mono text-xs font-medium transition ${
                  headersCopied
                    ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                    : "border-[#2A3244] bg-[#141925] text-[#CBD5E1] hover:bg-[#1E2536] hover:text-white"
                }`}
              >
                {headersCopied ? (
                  <>
                    <Check className="h-3.5 w-3.5" />
                    Copied All ✓
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    Copy All Headers
                  </>
                )}
              </button>
            </div>

            <div className="max-h-96 overflow-auto rounded-xl border border-[#232A3B] font-mono text-xs">
              <table className="w-full border-collapse text-left">
                <tbody>
                  {filteredHeaders.length === 0 ? (
                    <tr>
                      <td className="p-4 text-center text-[#94A3B8]">
                        No headers match &ldquo;{headerQuery}&rdquo;
                      </td>
                    </tr>
                  ) : (
                    filteredHeaders.map(([k, v], idx) => {
                      const isCritical = CRITICAL_HEADERS.has(k.toLowerCase());
                      return (
                        <tr
                          key={`${k}-${idx}`}
                          className={`border-b border-[#1E2536] align-top ${
                            idx % 2 === 0 ? "bg-[#080B11]/90" : "bg-[#0B0E16]/80"
                          } ${
                            isCritical
                              ? "border-l-4 border-l-[#60A5FA] bg-blue-950/25"
                              : ""
                          }`}
                        >
                          <td className="whitespace-nowrap px-4 py-2 font-semibold text-[#F1F5F9]">
                            {k}
                          </td>
                          <td className="break-all px-4 py-2 text-[#CBD5E1]">{v}</td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
