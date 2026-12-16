"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  Check,
  ClipboardPaste,
  FileUp,
  Loader2,
  Lock,
  MailSearch,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  analyzeEmlFile,
  analyzeRawEmail,
  analyzeSample,
  fetchSamples,
} from "@/lib/api";
import type { AnalysisResponse, SampleItem } from "@/types/analysis";
import { RiskHeader } from "@/components/RiskHeader";
import { SimpleView } from "@/components/SimpleView";
import { ForensicView } from "@/components/ForensicView";
import { ForensicReportPdf } from "@/components/ForensicReportPdf";
import { InboxWatcherPanel } from "@/components/InboxWatcherPanel";

const SCAN_STAGES = [
  "Parsing MIME & computing SHA-256",
  "Verifying SPF/DKIM/DMARC & SMTP hops",
  "Inspecting URLs, QR codes & hidden HTML",
  "Running local DistilBERT manipulation scan",
];

const CAPABILITIES = [
  "SPF / DKIM / DMARC",
  "URL & QR X-Ray",
  "HTML De-Cloaking",
  "Local DistilBERT",
];

export default function HomePage() {
  const [samples, setSamples] = useState<SampleItem[]>([]);
  const [samplesError, setSamplesError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<"upload" | "paste">("paste");
  const [rawEmail, setRawEmail] = useState("");
  const [dragActive, setDragActive] = useState(false);
  const [loading, setLoading] = useState(false);
  const [scanStage, setScanStage] = useState(0);
  const [loadingTarget, setLoadingTarget] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [analysis, setAnalysis] = useState<AnalysisResponse | null>(null);
  const [viewMode, setViewMode] = useState<"simple" | "forensic">("simple");
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (analysis) {
      window.scrollTo({ top: 0, behavior: "auto" });
    }
  }, [analysis]);

  useEffect(() => {
    fetchSamples()
      .then((data) => {
        setSamples(data);
        setSamplesError(null);
      })
      .catch((err) => {
        setSamplesError(
          err instanceof Error ? err.message : "Could not load samples from backend."
        );
      });
  }, []);

  const runWithStages = useCallback(
    async <T,>(targetLabel: string, task: () => Promise<T>): Promise<T> => {
      setError(null);
      setLoading(true);
      setLoadingTarget(targetLabel);
      setScanStage(0);

      const stageTimers = [
        setTimeout(() => setScanStage(1), 110),
        setTimeout(() => setScanStage(2), 230),
        setTimeout(() => setScanStage(3), 340),
      ];

      const minDelay = new Promise((resolve) => setTimeout(resolve, 460));

      try {
        const [result] = await Promise.all([task(), minDelay]);
        setScanStage(4);
        return result;
      } finally {
        stageTimers.forEach(clearTimeout);
        setLoading(false);
        setLoadingTarget(null);
      }
    },
    []
  );

  const handleFile = useCallback(
    async (file: File) => {
      try {
        const res = await runWithStages(file.name, () => analyzeEmlFile(file));
        setAnalysis(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to analyze .eml file.");
      }
    },
    [runWithStages]
  );

  const handleDrop = useCallback(
    (e: React.DragEvent<HTMLDivElement>) => {
      e.preventDefault();
      e.stopPropagation();
      setDragActive(false);
      const file = e.dataTransfer.files?.[0];
      if (file) {
        void handleFile(file);
      }
    },
    [handleFile]
  );

  const handlePasteAnalyze = async () => {
    if (!rawEmail.trim()) {
      setError("Please paste raw email headers and body first.");
      return;
    }
    try {
      const res = await runWithStages("raw_source.eml", () =>
        analyzeRawEmail(rawEmail)
      );
      setAnalysis(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to analyze raw email.");
    }
  };

  const handleSampleClick = async (name: string) => {
    try {
      const res = await runWithStages(name, () => analyzeSample(name));
      setAnalysis(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to analyze ${name}.`);
    }
  };

  const handleDownloadPdf = () => {
    window.print();
  };

  const handleSelectPillar = useCallback(
    (sectionId: string) => {
      if (viewMode !== "forensic") {
        setViewMode("forensic");
        setTimeout(() => {
          document.getElementById(sectionId)?.scrollIntoView({ behavior: "smooth" });
        }, 80);
      } else {
        document.getElementById(sectionId)?.scrollIntoView({ behavior: "smooth" });
      }
    },
    [viewMode]
  );

  const getSampleRiskMeta = (expected: string) => {
    if (expected === "High") {
      return {
        bar: "bg-[#B91C1C]",
        pill: "border-rose-500 bg-rose-200 text-rose-950",
        Icon: ShieldAlert,
      };
    }
    if (expected === "Medium") {
      return {
        bar: "bg-[#D97706]",
        pill: "border-amber-500 bg-amber-200 text-amber-950",
        Icon: AlertTriangle,
      };
    }
    return {
      bar: "bg-[#15803D]",
      pill: "border-emerald-500 bg-emerald-200 text-emerald-950",
      Icon: ShieldCheck,
    };
  };

  const breadcrumbTarget = analysis
    ? analysis.sample_name || analysis.headers.subject || "raw_scan"
    : "";

  return (
    <>
      <div id="screen-workbench" className="relative min-h-screen bg-[#F6F8FC] text-[#1F1F1F]">
        {/* Top Gmail-Style Navigation Bar */}
        <header className="sticky top-0 z-40 h-14 border-b border-[#E1E3E1] bg-[#F6F8FC]/95 backdrop-blur-md">
          <div className="flex h-full w-full items-center justify-between gap-4 px-4 sm:px-6 lg:px-10">
            {/* Left: Brand Emblem */}
            <div className="flex items-center gap-2.5">
              <img
                src={`${process.env.NEXT_PUBLIC_BASE_PATH || ""}/aegis_logo.jpeg`}
                alt="Aegis Logo"
                className="h-9 w-9 rounded-xl object-cover shadow-sm ring-1 ring-black/10"
              />
              <div className="flex items-center gap-2">
                <span className="text-base font-semibold tracking-tight text-[#1F1F1F]">
                  Aegis
                </span>
                <span className="hidden rounded-full border border-[#E1E3E1] bg-white px-2.5 py-0.5 font-mono text-[10px] font-medium text-[#5F6368] sm:inline-block">
                  v1.0 · FORENSICS
                </span>
              </div>
            </div>

            {/* Center: Contextual Breadcrumb (active analysis only) */}
            {analysis && (
              <nav
                aria-label="Breadcrumb"
                className="hidden min-w-0 items-center gap-1.5 font-mono text-xs text-[#5F6368] md:flex"
              >
                <button
                  type="button"
                  onClick={() => setAnalysis(null)}
                  className="rounded-md px-2 py-0.5 transition hover:bg-[#E8EAED] hover:text-[#1F1F1F]"
                >
                  Workbench
                </button>
                <span className="text-[#BDC1C6]">/</span>
                <span
                  className="max-w-[260px] truncate font-medium text-[#1F1F1F]"
                  title={breadcrumbTarget}
                >
                  {breadcrumbTarget}
                </span>
              </nav>
            )}

            {/* Right: Engine Status Pill */}
            <div
              className="flex items-center gap-2 rounded-full border border-[#E1E3E1] bg-white px-3 py-1 text-xs text-[#444746] shadow-sm"
              title="FastAPI forensic analysis engine for .eml parsing, QR decoding, and NLP inspection."
            >
              <span className="relative flex h-2 w-2">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-[#1E8E3E] opacity-60" />
                <span className="relative inline-flex h-2 w-2 rounded-full bg-[#1E8E3E]" />
              </span>
              <span className="hidden font-medium sm:inline">
                Live Forensic Engine
              </span>
              <span className="font-medium sm:hidden">Live</span>
            </div>
          </div>
        </header>

        <main className="relative z-10 w-full space-y-5 px-4 py-5 sm:space-y-6 sm:px-6 sm:py-7 lg:px-10">
          {/* Error Banner */}
          {error && (
            <div className="flex items-center gap-3 rounded-2xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-900 shadow-sm">
              <AlertCircle className="h-5 w-5 shrink-0 text-[#D93025]" />
              <span>{error}</span>
            </div>
          )}

          {/* 4-Stage Forensic Scan Transition */}
          {loading ? (
            <div className="mx-auto max-w-lg rounded-2xl border border-[#E1E3E1] bg-white p-6 shadow-sm">
              <div className="mb-4 flex items-center justify-between border-b border-[#E1E3E1] pb-3">
                <div className="flex items-center gap-2.5">
                  <Loader2 className="h-4 w-4 animate-spin text-[#0B57D0]" />
                  <span className="text-sm font-semibold text-[#1F1F1F]">
                    Running Forensic Analysis
                  </span>
                </div>
                {loadingTarget && (
                  <span className="max-w-[180px] truncate rounded-md border border-[#E1E3E1] bg-[#F8FAFD] px-2 py-0.5 font-mono text-[11px] text-[#5F6368]">
                    {loadingTarget}
                  </span>
                )}
              </div>

              <ul className="space-y-2.5 font-mono text-xs">
                {SCAN_STAGES.map((stage, idx) => {
                  const done = scanStage > idx;
                  const active = scanStage === idx;
                  return (
                    <li
                      key={stage}
                      className={`flex items-center gap-3 rounded-xl px-3 py-2 transition ${
                        done
                          ? "bg-emerald-50 text-emerald-800"
                          : active
                          ? "bg-[#E8F0FE] text-[#0B57D0]"
                          : "text-[#5F6368]"
                      }`}
                    >
                      <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-current text-[10px]">
                        {done ? (
                          <Check className="h-3 w-3" />
                        ) : active ? (
                          <Loader2 className="h-3 w-3 animate-spin" />
                        ) : (
                          idx + 1
                        )}
                      </span>
                      <span>{stage}</span>
                    </li>
                  );
                })}
              </ul>
            </div>
          ) : !analysis ? (
            /* Landing / Workbench View */
            <div className="space-y-6">
              {/* Compact Editorial Hero */}
              <div className="max-w-3xl space-y-2.5">
                <p className="font-mono text-[11px] font-semibold uppercase tracking-[0.14em] text-[#0B57D0]">
                  EMAIL SAFETY &amp; PHISHING CHECKER
                </p>
                <h1 className="font-editorial text-3xl font-medium tracking-tight text-[#1F1F1F] sm:text-4xl">
                  Check if a suspicious email is safe before you trust it.
                </h1>
                <p className="text-[15px] leading-relaxed text-[#3C4043]">
                  Paste an email, drop a{" "}
                  <code className="rounded border border-[#E1E3E1] bg-white px-1.5 py-0.5 font-mono text-xs font-medium text-[#1F1F1F]">
                    .eml
                  </code>{" "}
                  file, or connect your inbox below. Aegis explains every risk in plain English with full header, URL, and content forensics.
                </p>
                <div className="flex flex-wrap gap-2 pt-1">
                  {CAPABILITIES.map((cap) => (
                    <span
                      key={cap}
                      className="rounded-full border border-[#E1E3E1] bg-white px-3 py-1 font-mono text-xs font-medium text-[#3C4043] shadow-xs"
                    >
                      {cap}
                    </span>
                  ))}
                </div>
              </div>

              {/* 2-Column Grid */}
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
                {/* Left Column: Gmail-Style Compose/Intake Card */}
                <div className="space-y-5 rounded-2xl border border-[#E1E3E1] bg-white p-4 shadow-[0_1px_3px_rgba(0,0,0,0.06)] sm:p-6 lg:col-span-7">
                  {/* Segmented Mode Switcher */}
                  <div className="flex w-full rounded-full border border-[#E1E3E1] bg-[#F8FAFD] p-1 sm:inline-flex sm:w-auto">
                    <button
                      type="button"
                      onClick={() => setActiveTab("paste")}
                      className={`inline-flex flex-1 items-center justify-center gap-1.5 rounded-full px-3 py-1.5 text-xs font-medium transition sm:flex-initial sm:px-4 ${
                        activeTab === "paste"
                          ? "bg-[#0B57D0] text-white shadow-sm"
                          : "text-[#444746] hover:bg-[#E8EAED] hover:text-[#1F1F1F]"
                      }`}
                    >
                      <ClipboardPaste className="h-3.5 w-3.5 shrink-0" />
                      <span className="truncate">Paste Raw Source</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setActiveTab("upload")}
                      className={`inline-flex flex-1 items-center justify-center gap-1.5 rounded-full px-3 py-1.5 text-xs font-medium transition sm:flex-initial sm:px-4 ${
                        activeTab === "upload"
                          ? "bg-[#0B57D0] text-white shadow-sm"
                          : "text-[#444746] hover:bg-[#E8EAED] hover:text-[#1F1F1F]"
                      }`}
                    >
                      <FileUp className="h-3.5 w-3.5 shrink-0" />
                      <span className="truncate">Upload .EML File</span>
                    </button>
                  </div>

                  {activeTab === "upload" ? (
                    <div
                      onDragOver={(e) => {
                        e.preventDefault();
                        setDragActive(true);
                      }}
                      onDragLeave={() => setDragActive(false)}
                      onDrop={handleDrop}
                      onClick={() => fileInputRef.current?.click()}
                      className={`flex cursor-pointer flex-col items-center justify-center rounded-2xl border-2 px-4 py-8 text-center transition duration-150 sm:px-6 sm:py-11 ${
                        dragActive
                          ? "scale-[1.005] border-solid border-[#0B57D0] bg-[#E8F0FE]"
                          : "border-dashed border-[#C4C7C5] bg-[#F8FAFD] hover:border-[#0B57D0]/60 hover:bg-[#F2F6FC]"
                      }`}
                    >
                      <input
                        ref={fileInputRef}
                        type="file"
                        accept=".eml,message/rfc822,text/plain"
                        className="hidden"
                        onChange={(e) => {
                          const f = e.target.files?.[0];
                          if (f) void handleFile(f);
                        }}
                      />
                      <div className="mb-3.5 flex h-12 w-12 items-center justify-center rounded-full border border-[#D3E3FD] bg-[#E8F0FE] text-[#0B57D0]">
                        <MailSearch className="h-5 w-5" />
                      </div>
                      <p className="text-sm font-semibold text-[#1F1F1F]">
                        Drop an <code className="font-mono text-xs">.eml</code> file here, or click to browse
                      </p>
                      <p className="mt-1 font-mono text-xs text-[#5F6368]">
                        .eml · RFC 822
                      </p>
                      <div className="mt-5 inline-flex items-center gap-1.5 rounded-full border border-[#E1E3E1] bg-white px-3 py-1 text-[11px] text-[#444746]">
                        <Lock className="h-3 w-3 text-[#1E8E3E]" />
                        Read-only in memory · Scripts, images, and links are never executed
                      </div>
                    </div>
                  ) : (
                    <div className="space-y-3">
                      <div className="overflow-hidden rounded-xl border border-[#E1E3E1] bg-[#F8FAFD]">
                        <div className="flex items-center justify-between border-b border-[#E1E3E1] bg-[#F2F6FC] px-3.5 py-2 font-mono text-xs font-medium text-[#3C4043]">
                          <span>RFC 822 / Raw Headers + Body</span>
                          <div className="flex items-center gap-3">
                            <span className="tabular-nums">
                              {rawEmail.length.toLocaleString()} chars
                            </span>
                            {rawEmail.length > 0 && (
                              <button
                                type="button"
                                onClick={() => setRawEmail("")}
                                className="font-semibold text-[#0B57D0] underline underline-offset-2 hover:text-[#0842A0]"
                              >
                                Clear
                              </button>
                            )}
                          </div>
                        </div>
                        <textarea
                          value={rawEmail}
                          onChange={(e) => setRawEmail(e.target.value)}
                          onKeyDown={(e) => {
                            if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                              e.preventDefault();
                              void handlePasteAnalyze();
                            }
                          }}
                          rows={10}
                          placeholder={
                            "From: Security <alerts@example.com>\nSubject: Urgent Action Required\n\nPaste full raw email headers and body here..."
                          }
                          className="w-full resize-y bg-white p-3.5 font-mono text-[13px] leading-relaxed text-[#1F1F1F] placeholder:text-[#5F6368] focus:outline-none"
                        />
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <details className="group text-xs text-[#444746]">
                          <summary className="cursor-pointer select-none font-medium text-[#0B57D0] hover:underline">
                            How to copy raw email source
                          </summary>
                          <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-3">
                            <div className="rounded-lg border border-[#E1E3E1] bg-[#F8FAFD] px-3 py-2">
                              <div className="font-semibold text-[#1F1F1F]">Gmail</div>
                              <div className="mt-0.5 font-mono text-[11px] text-[#3C4043]">
                                ⋮ → Show original → Copy
                              </div>
                            </div>
                            <div className="rounded-lg border border-[#E1E3E1] bg-[#F8FAFD] px-3 py-2">
                              <div className="font-semibold text-[#1F1F1F]">Outlook</div>
                              <div className="mt-0.5 font-mono text-[11px] text-[#3C4043]">
                                ··· → View → View message source
                              </div>
                            </div>
                            <div className="rounded-lg border border-[#E1E3E1] bg-[#F8FAFD] px-3 py-2">
                              <div className="font-semibold text-[#1F1F1F]">Apple Mail</div>
                              <div className="mt-0.5 font-mono text-[11px] text-[#3C4043]">
                                View → Message → Raw Source
                              </div>
                            </div>
                          </div>
                        </details>

                        <button
                          type="button"
                          disabled={loading}
                          onClick={handlePasteAnalyze}
                          className="inline-flex w-full shrink-0 items-center justify-center gap-2 rounded-full bg-[#0B57D0] px-5 py-2.5 text-xs font-semibold text-white shadow-sm transition hover:bg-[#0842A0] disabled:opacity-50 sm:w-auto"
                        >
                          Check This Email →
                        </button>
                      </div>
                    </div>
                  )}
                </div>

                {/* Right Column: Gmail-Style Inbox Sample List */}
                <div className="overflow-hidden rounded-2xl border border-[#E1E3E1] bg-white shadow-[0_1px_3px_rgba(0,0,0,0.06)] lg:col-span-5">
                  <div className="border-b border-[#E1E3E1] bg-[#F8FAFD] px-5 py-4">
                    <div className="flex items-center justify-between gap-2">
                      <h2 className="text-sm font-semibold text-[#1F1F1F]">
                        Test Evidence Samples
                      </h2>
                      <span className="rounded-full border border-[#E1E3E1] bg-white px-2.5 py-0.5 font-mono text-[11px] font-medium text-[#444746]">
                        {samples.length || 5} .eml
                      </span>
                    </div>
                    <p className="mt-0.5 text-xs text-[#3C4043]">
                      Benign synthetic attack files for instant verification
                    </p>
                  </div>

                  {samplesError && (
                    <div className="m-4 rounded-xl border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
                      {samplesError}
                    </div>
                  )}

                  <div className="divide-y divide-[#F1F3F4]">
                    {samples.map((s) => {
                      const meta = getSampleRiskMeta(s.expected_risk);
                      const RiskIcon = meta.Icon;
                      return (
                        <button
                          key={s.name}
                          type="button"
                          disabled={loading}
                          onClick={() => void handleSampleClick(s.name)}
                          className="group relative flex w-full items-start justify-between gap-3 py-3.5 pl-5 pr-4 text-left transition-colors hover:bg-[#F2F6FC] disabled:opacity-50"
                        >
                          {/* 3px Left Severity Accent Bar */}
                          <span
                            className={`absolute bottom-0 left-0 top-0 w-[3px] ${meta.bar}`}
                            aria-hidden="true"
                          />

                          <div className="min-w-0 flex-1 space-y-1">
                            <div className="text-sm font-semibold text-[#1F1F1F]">
                              {s.title}
                            </div>
                            <p className="line-clamp-1 text-xs text-[#3C4043]">
                              {s.description}
                            </p>
                            <span className="inline-block max-w-full truncate rounded border border-[#E1E3E1] bg-[#F8FAFD] px-1.5 py-0.5 font-mono text-[11px] font-medium text-[#3C4043]">
                              {s.name}
                            </span>
                          </div>

                          <div className="flex shrink-0 items-center gap-2 pt-0.5">
                            <span
                              className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold ${meta.pill}`}
                            >
                              <RiskIcon className="h-3 w-3" />
                              {s.expected_risk}
                            </span>
                            <ArrowRight className="h-3.5 w-3.5 text-[#5F6368] transition-transform group-hover:translate-x-0.5 group-hover:text-[#0B57D0]" />
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>

              {/* Live IMAP Inbox Watcher Panel */}
              <InboxWatcherPanel onLoadAnalysis={(res) => setAnalysis(res)} />
            </div>
          ) : (
            /* Analysis Results View */
            <div className="space-y-6">
              <RiskHeader
                analysis={analysis}
                viewMode={viewMode}
                onViewModeChange={setViewMode}
                onDownloadPdf={handleDownloadPdf}
                onReset={() => setAnalysis(null)}
                onSelectPillar={handleSelectPillar}
              />

              {viewMode === "simple" ? (
                <SimpleView
                  analysis={analysis}
                  onSwitchToForensic={() => setViewMode("forensic")}
                />
              ) : (
                <ForensicView analysis={analysis} />
              )}
            </div>
          )}
        </main>
      </div>

      {/* Print-only PDF Forensic Dossier */}
      {analysis && <ForensicReportPdf analysis={analysis} />}
    </>
  );
}
