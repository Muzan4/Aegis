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
    highlight: "bg-rose-100 border-b-2 border-rose-500 text-rose-950",
    xrayHighlight: "bg-rose-100 border-b-2 border-rose-600 text-rose-950",
    pill: "border-rose-200 bg-rose-50 text-rose-800",
    pillActive: "border-rose-600 bg-rose-600 text-white",
    dot: "bg-rose-600",
    badge: "bg-rose-50 text-rose-800 border-rose-200",
  },
  Authority: {
    displayName: "Authority",
    whyAttackersUse:
      "Borrows trust from executives, banks, or IT teams to discourage questioning.",
    highlight: "bg-amber-100 border-b-2 border-amber-500 text-amber-950",
    xrayHighlight: "bg-amber-100 border-b-2 border-amber-600 text-amber-950",
    pill: "border-amber-200 bg-amber-50 text-amber-800",
    pillActive: "border-amber-600 bg-amber-600 text-white",
    dot: "bg-amber-600",
    badge: "bg-amber-50 text-amber-800 border-amber-200",
  },
  "Credential/Payment": {
    displayName: "Credential & Payment",
    whyAttackersUse:
      "Directs you toward logging in, resetting passwords, or sending funds.",
    highlight: "bg-red-100 border-b-2 border-red-500 text-red-950",
    xrayHighlight: "bg-red-100 border-b-2 border-red-600 text-red-950",
    pill: "border-red-200 bg-red-50 text-red-800",
    pillActive: "border-red-600 bg-red-600 text-white",
    dot: "bg-red-600",
    badge: "bg-red-50 text-red-800 border-red-200",
  },
  Isolation: {
    displayName: "Isolation",
    whyAttackersUse:
      "Asks for secrecy or blocks you from verifying through normal channels.",
    highlight: "bg-indigo-100 border-b-2 border-indigo-500 text-indigo-950",
    xrayHighlight: "bg-indigo-100 border-b-2 border-indigo-600 text-indigo-950",
    pill: "border-indigo-200 bg-indigo-50 text-indigo-800",
    pillActive: "border-indigo-600 bg-indigo-600 text-white",
    dot: "bg-indigo-600",
    badge: "bg-indigo-50 text-indigo-800 border-indigo-200",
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
          className="mx-0.5 inline-block rounded border border-amber-300 bg-amber-100 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-900"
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
              className={`pointer-events-none absolute bottom-full left-0 z-30 mb-2 w-72 max-w-[calc(100vw-3rem)] rounded-xl border border-[#E1E3E1] bg-white p-3.5 text-left font-sans text-xs text-[#1F1F1F] shadow-xl transition duration-150 sm:w-80 ${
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
                <span className="font-mono text-[11px] tabular-nums text-[#5F6368]">
                  {Math.round(span.confidence * 100)}% conf
                </span>
              </span>

              <span className="mb-2 block border-b border-[#E1E3E1] pb-2 text-[11px] leading-relaxed text-[#444746]">
                <strong className="font-semibold text-[#1F1F1F]">
                  Why attackers use this:{" "}
                </strong>
                {style.whyAttackersUse}
              </span>

              <span className="block text-[11px] leading-relaxed text-[#5F6368]">
                <strong className="font-medium text-[#1F1F1F]">Trigger: </strong>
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
            className="ml-1 font-mono text-[11px] text-[#0B57D0] underline underline-offset-2 hover:text-[#0842A0]"
          >
            Show all
          </button>
        )}
      </div>

      {/* Annotated Email Body / X-Ray Reading Pane */}
      <div
        className={`overflow-visible rounded-xl border p-3.5 font-mono text-[13px] leading-7 whitespace-pre-wrap break-words transition-colors duration-300 sm:p-5 ${
          decloakEnabled
            ? "border-[#0B57D0]/40 bg-[#F0F4F9] text-[#1F1F1F] shadow-inner"
            : "border-[#E1E3E1] bg-[#F8FAFD] text-[#1F1F1F]"
        }`}
      >
        {/* Inline X-Ray Callouts for Spy Pixels & Hidden CSS Blocks */}
        {decloakEnabled &&
          (trackingPixels.length > 0 || hiddenCssSnippets.length > 0) && (
            <div className="mb-4 flex flex-wrap gap-2 border-b border-[#E1E3E1] pb-3">
              {trackingPixels.map((px, i) => (
                <span
                  key={`px-chip-${i}`}
                  className="inline-flex items-center rounded border border-[#D3E3FD] bg-[#E8F0FE] px-2 py-0.5 font-mono text-[11px] text-[#0B57D0]"
                  title={px.src}
                >
                  [1×1 SPY PIXEL → {extractPixelHost(px.src)}]
                </span>
              ))}
              {hiddenCssSnippets.map((h, i) => (
                <span
                  key={`css-chip-${i}`}
                  className="inline-flex items-center rounded border border-dashed border-rose-300 bg-rose-50 px-2 py-0.5 font-mono text-[11px] text-rose-800"
                >
                  [HIDDEN CSS TEXT: &ldquo;{h.text}&rdquo;]
                </span>
              ))}
            </div>
          )}

        {text ? (
          segments
        ) : (
          <span className="italic text-[#5F6368]">(Empty email body)</span>
        )}
      </div>
    </div>
  );
}
