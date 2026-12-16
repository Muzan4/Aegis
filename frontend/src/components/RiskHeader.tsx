"use client";

import { useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  Copy,
  FileDown,
  Lock,
  Microscope,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
} from "lucide-react";
import type { AnalysisResponse } from "@/types/analysis";

interface RiskHeaderProps {
  analysis: AnalysisResponse;
  viewMode: "simple" | "forensic";
  onViewModeChange: (mode: "simple" | "forensic") => void;
  onDownloadPdf: () => void;
  onReset: () => void;
  onSelectPillar?: (sectionId: string) => void;
}

type PillarKey = "auth" | "links" | "decloak" | "nlp";

function classifyRulePillar(category: string): PillarKey {
  const lower = category.toLowerCase();
  if (lower.includes("header") || lower.includes("auth")) return "auth";
  if (lower.includes("url") || lower.includes("quish") || lower.includes("qr") || lower.includes("brand")) {
    return "links";
  }
  if (lower.includes("obfuscat") || lower.includes("cloak") || lower.includes("html") || lower.includes("pixel")) {
    return "decloak";
  }
  return "nlp";
}

export function RiskHeader({
  analysis,
  viewMode,
  onViewModeChange,
  onDownloadPdf,
  onReset,
  onSelectPillar,
}: RiskHeaderProps) {
  const [copied, setCopied] = useState(false);
  const { score, risk_band } = analysis.summary;

  const bandStyles = {
    Low: {
      arc: "#15803D",
      track: "rgba(21, 128, 61, 0.24)",
      badge: "bg-emerald-200 text-emerald-950 border-emerald-500",
      scoreText: "text-emerald-900",
      label: "LOW RISK",
      shortLabel: "Low Risk",
      Icon: ShieldCheck,
    },
    Medium: {
      arc: "#B45309",
      track: "rgba(180, 83, 9, 0.24)",
      badge: "bg-amber-200 text-amber-950 border-amber-500",
      scoreText: "text-amber-900",
      label: "MEDIUM RISK",
      shortLabel: "Medium Risk",
      Icon: AlertTriangle,
    },
    High: {
      arc: "#B91C1C",
      track: "rgba(185, 28, 28, 0.24)",
      badge: "bg-rose-200 text-rose-950 border-rose-500",
      scoreText: "text-rose-900",
      label: "HIGH RISK",
      shortLabel: "High Risk",
      Icon: ShieldAlert,
    },
  }[risk_band];

  const BandIcon = bandStyles.Icon;

  // 240-degree open-arc SVG dial geometry
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const arcLength = (240 / 360) * circumference;
  const clampedScore = Math.max(0, Math.min(100, score));
  const strokeDashoffset = arcLength - (clampedScore / 100) * arcLength;

  // 11 radial tick marks spanning 150deg to 390deg
  const ticks = Array.from({ length: 11 }, (_, i) => {
    const angleDeg = 150 + i * 24;
    const rad = (angleDeg * Math.PI) / 180;
    const innerR = 52;
    const outerR = 56;
    return {
      x1: 60 + innerR * Math.cos(rad),
      y1: 60 + innerR * Math.sin(rad),
      x2: 60 + outerR * Math.cos(rad),
      y2: 60 + outerR * Math.sin(rad),
    };
  });

  // Score Math: group rules into 4 core categories
  const pillarSums: Record<PillarKey, number> = {
    auth: 0,
    links: 0,
    decloak: 0,
    nlp: 0,
  };
  for (const r of analysis.rules) {
    pillarSums[classifyRulePillar(r.category)] += r.points;
  }

  const scoreSegments = [
    {
      key: "auth" as const,
      label: "Headers & Auth",
      points: pillarSums.auth,
      barColor: "bg-[#0B57D0]",
      dotColor: "bg-[#0B57D0]",
    },
    {
      key: "links" as const,
      label: "Links & QR",
      points: pillarSums.links,
      barColor: "bg-[#D93025]",
      dotColor: "bg-[#D93025]",
    },
    {
      key: "decloak" as const,
      label: "Hidden HTML & Trackers",
      points: pillarSums.decloak,
      barColor: "bg-[#F9AB00]",
      dotColor: "bg-[#F9AB00]",
    },
    {
      key: "nlp" as const,
      label: "Language & AI Tone",
      points: pillarSums.nlp,
      barColor: "bg-indigo-600",
      dotColor: "bg-indigo-600",
    },
  ].filter((s) => s.points > 0);

  const rawPointsSum = scoreSegments.reduce((acc, s) => acc + s.points, 0);
  const scaleDenom = Math.max(100, rawPointsSum);

  // 4-Pillar Inspection Status Strip data
  const { authentication, reply_to_mismatch, return_path_mismatch } =
    analysis.headers.forensics;
  const authFailed =
    authentication.spf.status.toLowerCase() === "fail" ||
    authentication.spf.status.toLowerCase() === "softfail" ||
    authentication.dkim.status.toLowerCase() === "fail" ||
    authentication.dmarc.status.toLowerCase() === "fail" ||
    reply_to_mismatch ||
    return_path_mismatch;

  const suspiciousUrls = analysis.urls.filter(
    (u) =>
      u.display_mismatch ||
      u.is_punycode ||
      u.has_homoglyphs ||
      Boolean(u.lookalike_match) ||
      u.source === "qr_code"
  );

  const hiddenElementsCount =
    analysis.decloak.zero_width_count +
    analysis.decloak.hidden_css_snippets.length +
    analysis.decloak.tracking_pixels.length +
    analysis.decloak.suspicious_tags.length;

  const spanCount = analysis.nlp.spans.length;
  const aiPct = Math.round((analysis.nlp.phishing_probability || 0) * 100);
  const nlpFlagged = spanCount > 0 || pillarSums.nlp > 0;

  const nlpStatusLabel =
    spanCount > 0
      ? `${spanCount} Manipulation Span${spanCount === 1 ? "" : "s"}`
      : pillarSums.nlp > 0
      ? `AI Phishing Risk (${aiPct}%)`
      : "No Manipulation";

  const pillars = [
    {
      sectionId: "forensic-auth",
      title: "Sender Identity",
      status: authFailed ? "Auth / Reply Mismatch" : "Verified",
      isAlert: authFailed,
      isSevere:
        authentication.spf.status.toLowerCase() === "fail" ||
        authentication.dmarc.status.toLowerCase() === "fail" ||
        reply_to_mismatch,
    },
    {
      sectionId: "forensic-urls",
      title: "Links & QR Codes",
      status:
        suspiciousUrls.length > 0
          ? `${suspiciousUrls.length} Suspicious Link${suspiciousUrls.length === 1 ? "" : "s"}`
          : "No Traps Found",
      isAlert: suspiciousUrls.length > 0,
      isSevere: suspiciousUrls.length > 0,
    },
    {
      sectionId: "forensic-decloak",
      title: "Hidden HTML & Pixels",
      status:
        hiddenElementsCount > 0
          ? `${hiddenElementsCount} Hidden Element${hiddenElementsCount === 1 ? "" : "s"}`
          : "Clean Markup",
      isAlert: hiddenElementsCount > 0,
      isSevere: analysis.decloak.suspicious_tags.length > 0,
    },
    {
      sectionId: "forensic-heatmap",
      title: "Language & Tone",
      status: nlpStatusLabel,
      isAlert: nlpFlagged,
      isSevere: analysis.nlp.phishing_probability >= 0.75 || analysis.nlp.spans.length >= 2,
    },
  ];

  const copyHash = async () => {
    try {
      await navigator.clipboard.writeText(analysis.sha256);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard API may be unavailable
    }
  };

  return (
    <>
      {/* Layer A: Compact Sticky Command Strip */}
      <div className="relative z-30 -mx-4 border-b border-[#E1E3E1] bg-white/95 px-4 py-2.5 backdrop-blur-md sm:-mx-6 sm:px-6 md:sticky md:top-14 lg:-mx-10 lg:px-10">
        <div className="flex flex-wrap items-center justify-between gap-2.5 md:grid md:grid-cols-[1fr_auto_1fr] md:gap-3">
          {/* Left: New Scan + Subject + Compact Score Pill */}
          <div className="order-1 flex min-w-0 items-center gap-2 sm:gap-2.5">
            <button
              type="button"
              onClick={onReset}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-full border border-[#E1E3E1] bg-[#F8FAFD] px-3 py-1.5 text-xs font-medium text-[#444746] transition hover:bg-[#E8EAED] hover:text-[#1F1F1F]"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Check Another</span>
              <span className="sm:hidden">Back</span>
            </button>

            <span className="hidden h-4 w-px bg-[#E1E3E1] sm:inline-block" />

            <span
              className="hidden max-w-[180px] truncate text-xs font-medium text-[#1F1F1F] md:inline-block lg:max-w-[320px]"
              title={analysis.headers.subject || "(No Subject)"}
            >
              {analysis.headers.subject || "(No Subject)"}
            </span>

            <span
              className={`inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold tabular-nums ${bandStyles.badge}`}
            >
              <BandIcon className="h-3 w-3" />
              {score}/100 · {bandStyles.shortLabel}
            </span>
          </div>

          {/* Center: Tactile Simple View | Forensic View Segmented Toggle */}
          <div
            className="order-3 grid w-full grid-cols-2 rounded-full border border-[#E1E3E1] bg-[#F8FAFD] p-1 md:order-2 md:inline-flex md:w-auto md:justify-self-center"
            role="group"
            aria-label="Analysis View Mode"
          >
            <button
              type="button"
              onClick={() => onViewModeChange("simple")}
              className={`inline-flex items-center justify-center gap-1.5 rounded-full px-3 py-1.5 text-xs font-medium transition sm:px-3.5 sm:py-1 ${
                viewMode === "simple"
                  ? "bg-[#0B57D0] text-white shadow-sm"
                  : "text-[#444746] hover:bg-[#E8EAED] hover:text-[#1F1F1F]"
              }`}
            >
              <UserCheck className="h-3.5 w-3.5 shrink-0" />
              <span className="truncate">Simple Summary</span>
            </button>
            <button
              type="button"
              onClick={() => onViewModeChange("forensic")}
              className={`inline-flex items-center justify-center gap-1.5 rounded-full px-3 py-1.5 text-xs font-medium transition sm:px-3.5 sm:py-1 ${
                viewMode === "forensic"
                  ? "bg-[#0B57D0] text-white shadow-sm"
                  : "text-[#444746] hover:bg-[#E8EAED] hover:text-[#1F1F1F]"
              }`}
            >
              <Microscope className="h-3.5 w-3.5 shrink-0" />
              <span className="truncate">Technical Forensics</span>
            </button>
          </div>

          {/* Right: Export PDF Dossier */}
          <button
            type="button"
            onClick={onDownloadPdf}
            className="order-2 inline-flex shrink-0 items-center gap-1.5 rounded-full bg-[#0B57D0] px-3 py-1.5 text-xs font-semibold text-white shadow-sm transition hover:bg-[#0842A0] md:order-3 md:justify-self-end md:px-4"
          >
            <FileDown className="h-3.5 w-3.5" />
            <span className="sm:hidden">PDF</span>
            <span className="hidden sm:inline">Save PDF Report</span>
          </button>
        </div>
      </div>

      {/* Layer B: Main Verdict Hero Card */}
      <section className="overflow-hidden rounded-2xl border border-[#E1E3E1] bg-white shadow-[0_1px_3px_rgba(0,0,0,0.06)]">
        <div className="flex flex-col items-start gap-5 p-4 sm:gap-6 sm:p-6 md:flex-row md:items-center">
          {/* Left: 240° Open-Arc Precision Risk Dial */}
          <div className="flex shrink-0 flex-col items-center gap-2 self-center md:self-auto">
            <div className="relative flex h-28 w-28 items-center justify-center">
              <svg
                className="h-28 w-28"
                viewBox="0 0 120 120"
                aria-label={`Risk score ${score} out of 100`}
              >
                {ticks.map((t, i) => (
                  <line
                    key={i}
                    x1={t.x1}
                    y1={t.y1}
                    x2={t.x2}
                    y2={t.y2}
                    stroke="#DADCE0"
                    strokeWidth="1.25"
                    strokeLinecap="round"
                  />
                ))}

                <circle
                  cx="60"
                  cy="60"
                  r={radius}
                  stroke={bandStyles.track}
                  strokeWidth="8"
                  strokeLinecap="round"
                  fill="none"
                  strokeDasharray={`${arcLength} ${circumference}`}
                  transform="rotate(150 60 60)"
                />

                <circle
                  cx="60"
                  cy="60"
                  r={radius}
                  stroke={bandStyles.arc}
                  strokeWidth="8"
                  strokeLinecap="round"
                  fill="none"
                  strokeDasharray={`${arcLength} ${circumference}`}
                  strokeDashoffset={strokeDashoffset}
                  transform="rotate(150 60 60)"
                  className="transition-all duration-700 ease-out"
                />
              </svg>

              <div className="absolute inset-0 flex flex-col items-center justify-center pt-1">
                <span
                  className={`font-mono text-3xl font-semibold tabular-nums leading-none ${bandStyles.scoreText}`}
                >
                  {score}
                </span>
                <span className="mt-1 font-mono text-[11px] font-semibold text-[#3C4043]">
                  / 100
                </span>
              </div>
            </div>

            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-0.5 font-mono text-[11px] font-semibold tracking-wider ${bandStyles.badge}`}
            >
              <BandIcon className="h-3.5 w-3.5" />
              {bandStyles.label}
            </span>
          </div>

          {/* Right: Email Identity, Score Math & 4-Pillar Strip */}
          <div className="min-w-0 flex-1 space-y-4">
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                {analysis.sample_name && (
                  <span className="rounded-md border border-[#E1E3E1] bg-[#F8FAFD] px-2 py-0.5 font-mono text-xs font-medium text-[#3C4043]">
                    {analysis.sample_name}
                  </span>
                )}
                <span className="font-mono text-xs text-[#3C4043]">
                  Analyzed {new Date(analysis.analyzed_at).toLocaleString()}
                </span>
              </div>

              <h2
                className="font-editorial break-words text-xl font-medium leading-snug tracking-tight text-[#1F1F1F] sm:text-2xl"
                title={analysis.headers.subject || "(No Subject)"}
              >
                {analysis.headers.subject || "(No Subject)"}
              </h2>

              <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-sm text-[#3C4043]">
                <div className="min-w-0 max-w-full truncate font-mono text-xs sm:text-sm">
                  <span className="font-sans font-semibold text-[#3C4043]">From: </span>
                  <span className="font-medium text-[#1F1F1F]" title={analysis.headers.from}>
                    {analysis.headers.from || "Unknown"}
                  </span>
                </div>
                {analysis.headers.to && (
                  <div className="min-w-0 max-w-full truncate font-mono text-xs text-[#3C4043]">
                    <span className="font-sans font-semibold">To: </span>
                    <span title={analysis.headers.to}>{analysis.headers.to}</span>
                  </div>
                )}
              </div>
            </div>

            {/* 1. Transparent Score Math Bar */}
            <div className="space-y-2 border-t border-[#E1E3E1] pt-3">
              <div className="flex items-center justify-between text-xs font-mono">
                <span className="font-semibold uppercase tracking-wider text-[#3C4043]">
                  Score Breakdown
                </span>
                <span className="font-semibold tabular-nums text-[#1F1F1F]">
                  Total: {score}/100
                  {rawPointsSum > 100 ? ` (capped from ${rawPointsSum})` : ""}
                </span>
              </div>

              {score === 0 || scoreSegments.length === 0 ? (
                <div className="space-y-1.5">
                  <div className="h-2.5 w-full overflow-hidden rounded-full border border-emerald-200 bg-emerald-50">
                    <div className="h-full w-full bg-[#1E8E3E]/80" />
                  </div>
                  <p className="font-mono text-xs font-medium text-emerald-800">
                    0 risk points triggered across all 4 inspection layers
                  </p>
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="flex h-2.5 w-full gap-0.5 overflow-hidden rounded-full bg-[#F1F3F4]">
                    {scoreSegments.map((seg) => (
                      <div
                        key={seg.key}
                        className={`h-full transition-all duration-500 ${seg.barColor}`}
                        style={{ width: `${(seg.points / scaleDenom) * 100}%` }}
                        title={`${seg.label}: +${seg.points} pts`}
                      />
                    ))}
                  </div>
                  <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1 font-mono text-xs text-[#3C4043]">
                    {scoreSegments.map((seg) => (
                      <span key={seg.key} className="inline-flex items-center gap-1.5">
                        <span className={`h-2 w-2 rounded-full ${seg.dotColor}`} />
                        <span>{seg.label}:</span>
                        <strong className="tabular-nums text-[#1F1F1F]">
                          +{seg.points} pts
                        </strong>
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {/* 2. 4-Pillar Inspection Status Strip */}
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 sm:gap-2.5">
              {pillars.map((p) => {
                const style = !p.isAlert
                  ? "border-emerald-500 bg-emerald-200/90 text-emerald-950 shadow-sm"
                  : p.isSevere
                  ? "border-rose-500 bg-rose-200/90 text-rose-950 shadow-sm"
                  : "border-amber-500 bg-amber-200/90 text-amber-950 shadow-sm";

                const Icon = !p.isAlert
                  ? ShieldCheck
                  : p.isSevere
                  ? ShieldAlert
                  : AlertTriangle;

                return (
                  <button
                    key={p.sectionId}
                    type="button"
                    onClick={() => onSelectPillar?.(p.sectionId)}
                    className={`group flex min-w-0 flex-col items-start gap-1 rounded-xl border px-3 py-2 text-left transition hover:brightness-95 ${style}`}
                    title={`Jump to ${p.title} forensic details`}
                  >
                    <span className="w-full truncate font-mono text-[10px] font-semibold uppercase tracking-wider text-[#3C4043] sm:text-[11px]">
                      {p.title}
                    </span>
                    <span className="inline-flex w-full min-w-0 items-center gap-1.5 text-xs font-semibold">
                      <Icon className="h-3.5 w-3.5 shrink-0" />
                      <span className="truncate">{p.status}</span>
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* Bottom Evidence Strip */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#E1E3E1] bg-[#F8FAFD] px-4 py-2.5 font-mono text-xs text-[#3C4043] sm:px-6">
          <div className="flex flex-wrap items-center gap-2">
            <span>SHA-256:</span>
            <span className="text-[#1F1F1F]" title={analysis.sha256}>
              {analysis.sha256.slice(0, 14)}…{analysis.sha256.slice(-10)}
            </span>
            <button
              type="button"
              onClick={copyHash}
              className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium transition ${
                copied
                  ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                  : "border-[#E1E3E1] bg-white text-[#444746] hover:bg-[#E8EAED] hover:text-[#1F1F1F]"
              }`}
              title="Copy full SHA-256 evidence hash"
            >
              {copied ? (
                <>
                  Copied <Check className="h-3 w-3" />
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" /> Copy Hash
                </>
              )}
            </button>
          </div>

          <div className="flex items-center gap-3 text-[11px]">
            <span>{analysis.size_bytes.toLocaleString()} bytes</span>
            <span className="text-[#DADCE0]">·</span>
            <span className="inline-flex items-center gap-1 text-[#444746]">
              <Lock className="h-3 w-3 text-[#1E8E3E]" />
              Chain of custody verified locally
            </span>
          </div>
        </div>
      </section>
    </>
  );
}
