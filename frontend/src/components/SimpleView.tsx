"use client";

import { useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  BrainCircuit,
  Check,
  ChevronDown,
  ChevronUp,
  Code2,
  EyeOff,
  FileWarning,
  Link2Off,
  MailWarning,
  QrCode,
  Radio,
  Reply,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import type { AnalysisResponse } from "@/types/analysis";

interface SimpleViewProps {
  analysis: AnalysisResponse;
  onSwitchToForensic?: () => void;
}

function getCategoryMeta(category: string) {
  const lower = category.toLowerCase();
  if (lower.includes("url") || lower.includes("link") || lower.includes("qr") || lower.includes("domain") || lower.includes("brand")) {
    return {
      Icon: Link2Off,
      tint: "bg-rose-500/15 text-rose-300 border-rose-500/35",
    };
  }
  if (lower.includes("cloak") || lower.includes("hidden") || lower.includes("html") || lower.includes("css") || lower.includes("obfuscat")) {
    return {
      Icon: EyeOff,
      tint: "bg-amber-500/15 text-amber-300 border-amber-500/35",
    };
  }
  if (lower.includes("nlp") || lower.includes("manipulat") || lower.includes("ai") || lower.includes("social")) {
    return {
      Icon: BrainCircuit,
      tint: "bg-blue-500/15 text-blue-300 border-blue-500/35",
    };
  }
  return {
    Icon: MailWarning,
    tint: "bg-[#1A2030] text-[#CBD5E1] border-[#2A3244]",
  };
}

function getSeverityPips(points: number) {
  if (points >= 22) return { count: 3, color: "bg-rose-400", label: "High impact" };
  if (points >= 12) return { count: 2, color: "bg-amber-400", label: "Moderate impact" };
  return { count: 1, color: "bg-[#94A3B8]", label: "Low impact" };
}

export function SimpleView({ analysis, onSwitchToForensic }: SimpleViewProps) {
  const [expandedRules, setExpandedRules] = useState<Record<number, boolean>>({});
  const { risk_band, next_step } = analysis.summary;
  const sortedRules = [...analysis.rules].sort((a, b) => b.points - a.points);

  const toggleRuleProof = (idx: number) => {
    setExpandedRules((prev) => ({ ...prev, [idx]: !prev[idx] }));
  };

  const guidanceTheme = {
    Low: {
      card: "border-emerald-500/30 bg-[#0B1714]/[0.95] backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_8px_32px_rgba(0,0,0,0.45)]",
      iconWrap: "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40",
      titleColor: "text-emerald-300",
      headline: "This email appears legitimate",
      Icon: ShieldCheck,
      checklist: [
        { ok: true, text: "Sender checks passed" },
        { ok: true, text: "No deceptive links found" },
        { ok: true, text: "Verify context before replying" },
      ],
    },
    Medium: {
      card: "border-amber-500/30 bg-[#17120B]/[0.95] backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_8px_32px_rgba(0,0,0,0.45)]",
      iconWrap: "bg-amber-500/20 text-amber-300 border border-amber-500/40",
      titleColor: "text-amber-300",
      headline: "Proceed with caution — verify independently",
      Icon: AlertTriangle,
      checklist: [
        { ok: false, text: "Pause before clicking links" },
        { ok: false, text: "Do not send sensitive info" },
        { ok: true, text: "Confirm via official channel" },
      ],
    },
    High: {
      card: "border-rose-500/30 bg-[#180E12]/[0.95] backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_8px_32px_rgba(0,0,0,0.45)]",
      iconWrap: "bg-rose-500/20 text-rose-300 border border-rose-500/40",
      titleColor: "text-rose-300",
      headline: "Do not trust or interact with this email",
      Icon: ShieldAlert,
      checklist: [
        { ok: false, text: "Do not click links" },
        { ok: false, text: "Do not reply directly" },
        { ok: true, text: "Visit official site in a new tab" },
      ],
    },
  }[risk_band];

  const GuidanceIcon = guidanceTheme.Icon;

  // 1. Collect "Hidden Tricks Inside This Email"
  const { decloak, urls, headers } = analysis;
  const { forensics } = headers;
  const qrCount = urls.filter((u) => u.source === "qr_code").length + decloak.qr_findings.length;
  const mismatchCount = urls.filter((u) => u.display_mismatch).length;

  const hiddenTricks: Array<{
    key: string;
    title: string;
    description: string;
    badge: string;
    Icon: typeof EyeOff;
  }> = [];

  if (decloak.tracking_pixels.length > 0) {
    hiddenTricks.push({
      key: "pixel",
      title: "1×1 Spy Pixel",
      description:
        "Silently alerts the sender the exact moment you open this email.",
      badge: `${decloak.tracking_pixels.length} pixel${decloak.tracking_pixels.length === 1 ? "" : "s"}`,
      Icon: Radio,
    });
  }
  if (decloak.hidden_css_snippets.length > 0) {
    hiddenTricks.push({
      key: "css",
      title: "Invisible Text",
      description:
        "Words hidden with CSS tricks to confuse basic spam filters.",
      badge: `${decloak.hidden_css_snippets.length} block${decloak.hidden_css_snippets.length === 1 ? "" : "s"}`,
      Icon: EyeOff,
    });
  }
  if (decloak.zero_width_count > 0) {
    hiddenTricks.push({
      key: "zwsp",
      title: "Invisible Characters",
      description:
        "Hidden Unicode characters inserted inside words to evade keyword checks.",
      badge: `${decloak.zero_width_count} char${decloak.zero_width_count === 1 ? "" : "s"}`,
      Icon: Sparkles,
    });
  }
  if (qrCount > 0) {
    hiddenTricks.push({
      key: "qr",
      title: "QR Code Disguise",
      description:
        "Hides a web link inside an image so desktop link scanners miss it.",
      badge: `${urls.filter((u) => u.source === "qr_code").length || decloak.qr_findings.length} QR`,
      Icon: QrCode,
    });
  }
  if (forensics.reply_to_mismatch) {
    hiddenTricks.push({
      key: "replyto",
      title: "Hidden Reply Trap",
      description:
        "Hitting Reply sends your message to a different address than the sender shown.",
      badge: forensics.reply_to_domain || "Mismatch",
      Icon: Reply,
    });
  }
  if (mismatchCount > 0) {
    hiddenTricks.push({
      key: "mismatch",
      title: "Disguised Link Text",
      description:
        "The visible link text shows one web address, while clicking goes somewhere else.",
      badge: `${mismatchCount} link${mismatchCount === 1 ? "" : "s"}`,
      Icon: Link2Off,
    });
  }
  if (decloak.suspicious_tags.length > 0) {
    hiddenTricks.push({
      key: "tags",
      title: "Embedded Script / Form",
      description:
        "Contains active HTML script or form elements inside the message or attachments.",
      badge: `${decloak.suspicious_tags.length} tag${decloak.suspicious_tags.length === 1 ? "" : "s"}`,
      Icon: FileWarning,
    });
  }

  // 3. Collect "What Checked Out Safely"
  const safeChecks: string[] = [];
  const spfPass = forensics.authentication.spf.status.toLowerCase() === "pass";
  const dkimPass = forensics.authentication.dkim.status.toLowerCase() === "pass";
  const dmarcPass = forensics.authentication.dmarc.status.toLowerCase() === "pass";

  if (spfPass && dkimPass) {
    safeChecks.push("SPF & DKIM passed");
  } else if (spfPass) {
    safeChecks.push("SPF sender check passed");
  } else if (dkimPass) {
    safeChecks.push("DKIM signature passed");
  }
  if (dmarcPass) {
    safeChecks.push("DMARC anti-spoofing passed");
  }
  if (!forensics.reply_to_mismatch) {
    safeChecks.push("No hidden Reply-To redirect");
  }
  if (decloak.tracking_pixels.length === 0) {
    safeChecks.push("No hidden tracking pixels");
  }
  if (decloak.zero_width_count === 0 && decloak.hidden_css_snippets.length === 0) {
    safeChecks.push("No invisible text or Unicode cloaking");
  }
  if (!urls.some((u) => Boolean(u.lookalike_match) || u.has_homoglyphs || u.is_punycode)) {
    safeChecks.push("No spoofed brand domains");
  }
  if (analysis.nlp.spans.length === 0 && analysis.nlp.phishing_probability < 0.45) {
    safeChecks.push("No urgent or coercive language detected");
  }

  return (
    <div className="space-y-6">
      {/* 1. Hero "What To Do Next" Advisory Card */}
      <section
        className={`rounded-2xl border p-6 ${guidanceTheme.card}`}
      >
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start">
          <div
            className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-full ${guidanceTheme.iconWrap}`}
          >
            <GuidanceIcon className="h-5 w-5" />
          </div>

          <div className="flex-1 space-y-3">
            <div>
              <p className={`font-mono text-[11px] font-semibold uppercase tracking-[0.12em] ${guidanceTheme.titleColor}`}>
                What To Do Next
              </p>
              <h3 className="mt-0.5 text-lg font-semibold text-[#F1F5F9]">
                {guidanceTheme.headline}
              </h3>
            </div>

            <p className="text-[15px] leading-relaxed text-[#E2E8F0]">
              {next_step}
            </p>

            {/* Quick Safety Checklist */}
            <div className="flex flex-wrap gap-2 pt-1">
              {guidanceTheme.checklist.map((item, idx) => (
                <span
                  key={idx}
                  className="inline-flex items-center gap-1.5 rounded-full border border-[#2A3244] bg-[#0B0E16]/80 px-3 py-1 text-xs font-medium text-[#E2E8F0]"
                >
                  {item.ok ? (
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                  ) : (
                    <X className="h-3.5 w-3.5 text-rose-400" />
                  )}
                  {item.text}
                </span>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* 2. "Hidden Tricks Inside This Email" Spotlight Section */}
      {hiddenTricks.length > 0 && (
        <section className="space-y-3 rounded-2xl border border-amber-500/30 bg-[#0D1117]/[0.92] p-5 backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_8px_32px_rgba(0,0,0,0.4)]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <EyeOff className="h-4 w-4 text-amber-400" />
              <h3 className="text-base font-semibold text-slate-100">
                Hidden Tricks Inside This Email
              </h3>
            </div>
            <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-amber-300">
              {hiddenTricks.length} covert signal{hiddenTricks.length === 1 ? "" : "s"}
            </span>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            {hiddenTricks.map((trick) => {
              const TrickIcon = trick.Icon;
              return (
                <div
                  key={trick.key}
                  className="flex items-start gap-3 rounded-xl border border-white/10 bg-[#161B26]/90 p-3.5"
                >
                  <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-amber-500/30 bg-amber-500/10 text-amber-300">
                    <TrickIcon className="h-4 w-4" />
                  </div>
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-slate-100">
                        {trick.title}
                      </span>
                      <span className="rounded border border-white/10 bg-[#0D1117] px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                        {trick.badge}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed text-slate-300">
                      {trick.description}
                    </p>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* 3. Plain-English Findings ("Why this email was flagged") */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-base font-semibold text-[#F1F5F9]">
            Why this email was flagged ({sortedRules.length})
          </h3>
          <span className="font-mono text-xs text-[#94A3B8]">
            Sorted by highest risk impact
          </span>
        </div>

        {sortedRules.length === 0 ? (
          <div className="flex items-center gap-3 rounded-2xl border border-emerald-500/30 bg-[#0B1714]/[0.95] p-5 text-[15px] text-emerald-200 backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]">
            <ShieldCheck className="h-5 w-5 shrink-0 text-emerald-400" />
            <span>
              No phishing indicators or deceptive tricks were detected in this email.
            </span>
          </div>
        ) : (
          <div className="space-y-3">
            {sortedRules.map((rule, idx) => {
              const { Icon, tint } = getCategoryMeta(rule.category);
              const pips = getSeverityPips(rule.points);
              const isExpanded = Boolean(expandedRules[idx]);

              return (
                <div
                  key={`${rule.category}-${idx}`}
                  className="space-y-3 rounded-xl border border-white/10 bg-[#0D1117]/[0.92] p-4 backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_4px_20px_rgba(0,0,0,0.35)]"
                >
                  <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-start">
                    <div className="flex items-start gap-3.5">
                      <div
                        className={`mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border ${tint}`}
                      >
                        <Icon className="h-4 w-4" />
                      </div>
                      <div className="space-y-1.5">
                        <span className="inline-block font-mono text-xs font-semibold uppercase tracking-wide text-[#94A3B8]">
                          {rule.category}
                        </span>
                        <p className="text-[15px] leading-relaxed text-[#F1F5F9]">
                          {rule.simple_explanation}
                        </p>
                        <button
                          type="button"
                          onClick={() => toggleRuleProof(idx)}
                          aria-expanded={isExpanded}
                          className="inline-flex items-center gap-1 pt-0.5 font-mono text-xs text-slate-400 transition hover:text-slate-200"
                        >
                          <Code2 className="h-3 w-3" />
                          <span>{isExpanded ? "Hide technical proof" : "Show technical proof"}</span>
                          {isExpanded ? (
                            <ChevronUp className="h-3 w-3" />
                          ) : (
                            <ChevronDown className="h-3 w-3" />
                          )}
                        </button>
                      </div>
                    </div>

                    {/* Right: 3-pip severity meter + monospace point badge */}
                    <div className="flex shrink-0 items-center gap-2.5 self-end sm:self-start">
                      <div
                        className="flex items-center gap-1"
                        title={pips.label}
                        aria-label={pips.label}
                      >
                        {[1, 2, 3].map((level) => (
                          <span
                            key={level}
                            className={`h-2 w-2 rounded-full ${
                              level <= pips.count ? pips.color : "bg-[#232A3B]"
                            }`}
                          />
                        ))}
                      </div>
                      <span className="rounded-md border border-[#2A3244] bg-[#080B11] px-2 py-0.5 font-mono text-xs font-semibold tabular-nums text-[#F1F5F9]">
                        +{rule.points} pts
                      </span>
                    </div>
                  </div>

                  {isExpanded && (
                    <div className="rounded-lg border border-white/10 bg-[#161B26] p-3 font-mono text-xs leading-relaxed text-slate-300">
                      {rule.forensic_detail}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* 4. "What Checked Out Safely" Reassurance Strip */}
      {safeChecks.length > 0 && (
        <section className="rounded-xl border border-emerald-500/25 bg-[#0B1714]/[0.92] px-4 py-3.5 backdrop-blur-xl">
          <div className="mb-2 flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-emerald-300">
            <ShieldCheck className="h-3.5 w-3.5" />
            <span>What Checked Out Safely</span>
          </div>
          <div className="flex flex-wrap gap-2">
            {safeChecks.map((check) => (
              <span
                key={check}
                className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-1 text-xs text-emerald-200"
              >
                <Check className="h-3 w-3 text-emerald-400" />
                {check}
              </span>
            ))}
          </div>
        </section>
      )}

      {/* 5. Bridge Footer */}
      {onSwitchToForensic && (
        <button
          type="button"
          onClick={onSwitchToForensic}
          className="group flex w-full items-center justify-between gap-3 rounded-xl border border-white/10 bg-[#0D1117]/[0.92] px-5 py-3.5 text-left backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.06)] transition hover:border-white/20 hover:bg-[#131922]/[0.95]"
        >
          <span className="text-sm text-[#CBD5E1]">
            Want to inspect the raw proof (headers, routing hops, URL X-Ray, and AI heatmap)?{" "}
            <strong className="font-semibold text-white">
              Switch to Forensic View
            </strong>
          </span>
          <ArrowRight className="h-4 w-4 shrink-0 text-[#F1F5F9] transition-transform group-hover:translate-x-0.5" />
        </button>
      )}
    </div>
  );
}
