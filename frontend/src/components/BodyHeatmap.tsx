"use client";

import { Fragment, useState, type ReactNode } from "react";
import type { ManipulationSpan, TacticType } from "@/types/analysis";

interface BodyHeatmapProps {
  text: string;
  spans: ManipulationSpan[];
  tacticCounts: Record<TacticType, number>;
  decloakEnabled?: boolean;
  hiddenCssSnippets?: Array<{ technique: string; text: string }>;
  trackingPixels?: Array<{ src: string; alt: string }>;
}

const TACTIC_STYLES: Record<
  TacticType,
  {
    displayName: string;
    whyAttackersUse: string;
    highlight: string;
    xrayHighlight: string;
    pill: string;
    pillActive: string;
    dot: string;
    badge: string;
  }
> = {
  Urgency: {
    displayName: "Urgency",
    whyAttackersUse:
      "Creates artificial time pressure so you act before double-checking.",
    highlight: "bg-rose-500/20 border-b-2 border-rose-400 text-rose-100",
    xrayHighlight: "bg-rose-500/25 border-b-2 border-rose-300 text-rose-50",
    pill: "border-rose-500/35 bg-rose-500/10 text-rose-300",
    pillActive: "border-rose-400 bg-rose-500 text-white",
    dot: "bg-rose-400",
    badge: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  },
  Authority: {
    displayName: "Authority",
    whyAttackersUse:
      "Borrows trust from executives, banks, or IT teams to discourage questioning.",
    highlight: "bg-amber-500/20 border-b-2 border-amber-400 text-amber-100",
    xrayHighlight: "bg-amber-500/25 border-b-2 border-amber-300 text-amber-50",
    pill: "border-amber-500/35 bg-amber-500/10 text-amber-300",
    pillActive: "border-amber-400 bg-amber-500 text-[#07090E]",
    dot: "bg-amber-400",
    badge: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  },
  "Credential/Payment": {
    displayName: "Credential & Payment",
    whyAttackersUse:
      "Directs you toward logging in, resetting passwords, or sending funds.",
    highlight: "bg-red-500/20 border-b-2 border-red-400 text-red-100",
    xrayHighlight: "bg-red-500/25 border-b-2 border-red-300 text-red-50",
    pill: "border-red-500/35 bg-red-500/10 text-red-300",
    pillActive: "border-red-400 bg-red-500 text-white",
    dot: "bg-red-400",
    badge: "bg-red-500/20 text-red-300 border-red-500/40",
  },
  Isolation: {
    displayName: "Isolation",
    whyAttackersUse:
      "Asks for secrecy or blocks you from verifying through normal channels.",
    highlight: "bg-indigo-500/20 border-b-2 border-indigo-400 text-indigo-100",
    xrayHighlight: "bg-indigo-500/25 border-b-2 border-indigo-300 text-indigo-50",
    pill: "border-indigo-500/35 bg-indigo-500/10 text-indigo-300",
    pillActive: "border-indigo-400 bg-indigo-500 text-white",
    dot: "bg-indigo-400",
    badge: "bg-indigo-500/20 text-indigo-300 border-indigo-500/40",
  },
};

function renderWithZwspMarkers(segment: string, decloakEnabled: boolean): ReactNode {
  if (!decloakEnabled) return segment;
  const parts = segment.split(/((?:\[ZWSP\]|[\u200B\u200C\u200D\uFEFF])+)/g);
  if (parts.length === 1) return segment;

  return parts.map((part, i) => {
    if (/^(?:\[ZWSP\]|[\u200B\u200C\u200D\uFEFF])+$/.test(part)) {
      const count = (part.match(/\[ZWSP\]|[\u200B\u200C\u200D\uFEFF]/g) || []).length;
      return (
        <span
          key={`zw-${i}`}
          className="mx-0.5 inline-block rounded border border-amber-400/50 bg-amber-400/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-300"
          title="Invisible zero-width Unicode characters revealed by X-Ray"
        >
          [INVISIBLE CHAR ×{count}]
        </span>
      );
    }
    return <Fragment key={`txt-${i}`}>{part}</Fragment>;
  });
}

function extractPixelHost(src: string): string {
  try {
    return new URL(src).host || src;
  } catch {
    return src || "inline";
  }
}

export function BodyHeatmap({
  text,
  spans,
  tacticCounts,
  decloakEnabled = false,
  hiddenCssSnippets = [],
  trackingPixels = [],
}: BodyHeatmapProps) {
  const [activeTactic, setActiveTactic] = useState<TacticType | null>(null);
  const [pinnedSpanIdx, setPinnedSpanIdx] = useState<number | null>(null);

  const sortedSpans = [...spans].sort((a, b) => a.start - b.start);

  const segments: ReactNode[] = [];
  let cursor = 0;

  sortedSpans.forEach((span, idx) => {
    const safeStart = Math.max(cursor, Math.min(span.start, text.length));
    const safeEnd = Math.max(safeStart, Math.min(span.end, text.length));

    if (safeStart > cursor) {
      segments.push(
        <span key={`plain-${idx}`}>
          {renderWithZwspMarkers(text.slice(cursor, safeStart), decloakEnabled)}
        </span>
      );
    }

    if (safeEnd > safeStart) {
      const style = TACTIC_STYLES[span.tactic];
      const isFilteredOut = activeTactic !== null && activeTactic !== span.tactic;
      const isPinned = pinnedSpanIdx === idx;
      const sliceText = text.slice(safeStart, safeEnd);

      if (isFilteredOut) {
        segments.push(
          <span key={`dim-${idx}`} className="opacity-45 transition-opacity">
            {renderWithZwspMarkers(sliceText, decloakEnabled)}
          </span>
        );
      } else {
        segments.push(
          <span
            key={`span-${idx}`}
            role="button"
            tabIndex={0}
            onClick={() => setPinnedSpanIdx((prev) => (prev === idx ? null : idx))}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                setPinnedSpanIdx((prev) => (prev === idx ? null : idx));
              }
            }}
            className={`group relative inline cursor-pointer rounded-sm px-0.5 transition ${
              decloakEnabled ? style.xrayHighlight : style.highlight
            }`}
          >
            {renderWithZwspMarkers(sliceText, decloakEnabled)}
            <span
              role="tooltip"
              className={`pointer-events-none absolute bottom-full left-0 z-30 mb-2 w-80 max-w-[85vw] rounded-xl border border-white/15 bg-[#161B26] p-3.5 text-left font-sans text-xs text-slate-100 shadow-2xl transition duration-150 ${
                isPinned
                  ? "visible opacity-100"
                  : "invisible opacity-0 group-hover:visible group-hover:opacity-100"
              }`}
            >
              <span className="mb-2 flex items-center justify-between gap-2">
                <span
                  className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${style.badge}`}
                >
                  {style.displayName}
                </span>
                <span className="font-mono text-[11px] tabular-nums text-slate-400">
                  {Math.round(span.confidence * 100)}% conf
                </span>
              </span>

              <span className="mb-2 block border-b border-white/10 pb-2 text-[11px] leading-relaxed text-slate-300">
                <strong className="font-semibold text-slate-100">
                  Why attackers use this:{" "}
                </strong>
                {style.whyAttackersUse}
              </span>

              <span className="block text-[11px] leading-relaxed text-slate-400">
                <strong className="font-medium text-slate-200">Trigger: </strong>
                {span.reason}
              </span>
            </span>
          </span>
        );
      }
    }

    cursor = safeEnd;
  });

  if (cursor < text.length) {
    segments.push(
      <span key="plain-tail">
        {renderWithZwspMarkers(text.slice(cursor), decloakEnabled)}
      </span>
    );
  }

  return (
    <div className="space-y-3 overflow-visible">
      {/* Interactive Tactic Filter Pills */}
      <div className="flex flex-wrap items-center gap-2">
        {(Object.keys(TACTIC_STYLES) as TacticType[]).map((tactic) => {
          const style = TACTIC_STYLES[tactic];
          const count = tacticCounts[tactic] || 0;
          const isSelected = activeTactic === tactic;

          return (
            <button
              key={tactic}
              type="button"
              onClick={() =>
                setActiveTactic((prev) => (prev === tactic ? null : tactic))
              }
              aria-pressed={isSelected}
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition ${
                isSelected ? style.pillActive : `${style.pill} hover:opacity-90`
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  isSelected ? "bg-current" : style.dot
                }`}
              />
              {style.displayName}
              <span className="font-mono text-[11px] tabular-nums opacity-80">
                ({count})
              </span>
            </button>
          );
        })}

        {activeTactic && (
          <button
            type="button"
            onClick={() => setActiveTactic(null)}
            className="ml-1 font-mono text-[11px] text-[#94A3B8] underline underline-offset-2 hover:text-white"
          >
            Show all
          </button>
        )}
      </div>

      {/* Annotated Email Body / Dark X-Ray Chamber */}
      <div
        className={`overflow-visible rounded-xl border p-5 font-mono text-xs leading-7 whitespace-pre-wrap break-words transition-colors duration-300 ${
          decloakEnabled
            ? "border-[#2563EB]/60 bg-[#05070C] text-[#F1F5F9] shadow-[inset_0_0_24px_rgba(37,99,235,0.08)]"
            : "border-[#232A3B] bg-[#080B11]/90 text-[#E2E8F0]"
        }`}
      >
        {/* Inline X-Ray Callouts for Spy Pixels & Hidden CSS Blocks */}
        {decloakEnabled &&
          (trackingPixels.length > 0 || hiddenCssSnippets.length > 0) && (
            <div className="mb-4 flex flex-wrap gap-2 border-b border-white/10 pb-3">
              {trackingPixels.map((px, i) => (
                <span
                  key={`px-chip-${i}`}
                  className="inline-flex items-center rounded border border-blue-400/40 bg-blue-500/15 px-2 py-0.5 font-mono text-[11px] text-blue-300"
                  title={px.src}
                >
                  [1×1 SPY PIXEL → {extractPixelHost(px.src)}]
                </span>
              ))}
              {hiddenCssSnippets.map((h, i) => (
                <span
                  key={`css-chip-${i}`}
                  className="inline-flex items-center rounded border border-dashed border-rose-400/50 bg-rose-500/15 px-2 py-0.5 font-mono text-[11px] text-rose-200"
                >
                  [HIDDEN CSS TEXT: &ldquo;{h.text}&rdquo;]
                </span>
              ))}
            </div>
          )}

        {text ? (
          segments
        ) : (
          <span className="italic text-[#94A3B8]">(Empty email body)</span>
        )}
      </div>
    </div>
  );
}
