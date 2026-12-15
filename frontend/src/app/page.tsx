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
import Galaxy from "@/components/Galaxy";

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
  const [activeTab, setActiveTab] = useState<"upload" | "paste">("upload");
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
        bar: "bg-rose-400",
        pill: "border-rose-500/40 bg-rose-500/15 text-rose-300",
        Icon: ShieldAlert,
      };
    }
    if (expected === "Medium") {
      return {
        bar: "bg-amber-400",
        pill: "border-amber-500/40 bg-amber-500/15 text-amber-300",
        Icon: AlertTriangle,
      };
    }
    return {
      bar: "bg-emerald-400",
      pill: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
      Icon: ShieldCheck,
    };
  };

  const breadcrumbTarget = analysis
    ? analysis.sample_name || analysis.headers.subject || "raw_scan"
    : "";

  return (
    <>
      <div id="screen-workbench" className="relative min-h-screen bg-[#07090E]">
        {/* Interactive Galaxy Starfield Background */}
        <div className="pointer-events-none fixed inset-0 z-0">
          <Galaxy
            transparent={false}
            backgroundColor="#07090E"
            density={0.95}
            glowIntensity={0.32}
            flareIntensity={0.85}
            starSpeed={0.35}
            twinkleIntensity={0.3}
            rotationSpeed={0.05}
            saturation={0.18}
            hueShift={210}
            mouseRepulsion
            clickWarp
            opacity={0.95}
          />
        </div>

        {/* Top Instrument Navigation Bar */}
        <header className="sticky top-0 z-40 h-14 border-b border-[#232A3B] bg-[#07090E]/85 backdrop-blur-md">
          <div className="flex h-full w-full items-center justify-between gap-4 px-4 sm:px-6 lg:px-10">
            {/* Left: Brand Emblem */}
            <div className="flex items-center gap-2.5">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-[#2A3244] bg-[#F1F5F9] text-[#07090E] shadow-sm">
                <Shield className="h-4 w-4" />
              </div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-semibold tracking-tight text-[#F1F5F9]">
                  Aegis
                </span>
                <span className="hidden rounded border border-[#2A3244] bg-[#141925] px-2 py-0.5 font-mono text-[10px] font-medium text-[#94A3B8] sm:inline-block">
                  v1.0 · FORENSICS
                </span>
              </div>
            </div>

            {/* Center: Contextual Breadcrumb (active analysis only) */}
            {analysis && (
              <nav
                aria-label="Breadcrumb"
                className="hidden min-w-0 items-center gap-1.5 font-mono text-xs text-[#94A3B8] md:flex"
              >
                <button
                  type="button"
                  onClick={() => setAnalysis(null)}
                  className="rounded px-1.5 py-0.5 transition hover:bg-white/10 hover:text-white"
                >
                  Workbench
                </button>
                <span className="text-[#3A4560]">/</span>
                <span
                  className="max-w-[260px] truncate text-[#F1F5F9]"
                  title={breadcrumbTarget}
                >
                  {breadcrumbTarget}
                </span>
              </nav>
            )}

            {/* Right: Live Local Privacy Pill */}
            <div
              className="flex items-center gap-2 rounded-full border border-[#232A3B] bg-[#0E121B]/90 px-3 py-1 text-xs text-[#CBD5E1] shadow-sm"
              title="All .eml parsing, QR decoding, and AI analysis run strictly on your device. No data leaves this machine."
            >
              <span className="relative flex h-2 w-2">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                <span className="relative inline-flex h-2 w-2 rounded-full bg-emerald-400" />
              </span>
              <span className="hidden font-medium sm:inline">
                100% Local · Offline Engine
              </span>
              <span className="font-medium sm:hidden">Local</span>
            </div>
          </div>
        </header>

        <main className="relative z-10 w-full space-y-6 px-4 py-7 sm:px-6 lg:px-10">
          {/* Error Banner */}
          {error && (
            <div className="flex items-center gap-3 rounded-xl border border-rose-500/30 bg-[#180E12]/[0.95] p-4 text-sm text-rose-200 backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]">
              <AlertCircle className="h-5 w-5 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          {/* 4-Stage Forensic Scan Transition */}
          {loading ? (
            <div className="mx-auto max-w-lg rounded-2xl border border-white/10 bg-[#0D1117]/[0.92] p-6 backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_8px_32px_rgba(0,0,0,0.45)]">
              <div className="mb-4 flex items-center justify-between border-b border-[#232A3B] pb-3">
                <div className="flex items-center gap-2.5">
                  <Loader2 className="h-4 w-4 animate-spin text-[#60A5FA]" />
                  <span className="text-sm font-semibold text-[#F1F5F9]">
                    Running Forensic Analysis
                  </span>
                </div>
                {loadingTarget && (
                  <span className="max-w-[180px] truncate rounded border border-[#2A3244] bg-[#080B11] px-2 py-0.5 font-mono text-[11px] text-[#94A3B8]">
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
                      className={`flex items-center gap-3 rounded-lg px-3 py-2 transition ${
                        done
                          ? "bg-emerald-500/15 text-emerald-300"
                          : active
                          ? "bg-[#161B28] text-[#F1F5F9]"
                          : "text-[#64748B]"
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
                <p className="font-mono text-[11px] font-medium uppercase tracking-[0.14em] text-[#94A3B8]">
                  EMAIL FORENSICS &amp; PHISHING ANALYSIS
                </p>
                <h1 className="font-editorial text-3xl font-medium tracking-tight text-[#F1F5F9] sm:text-4xl">
                  Inspect a suspicious email before you trust it.
                </h1>
                <p className="text-sm leading-relaxed text-[#CBD5E1]">
                  Drop an{" "}
                  <code className="rounded border border-[#2A3244] bg-[#141925] px-1.5 py-0.5 font-mono text-xs text-[#F1F5F9]">
                    .eml
                  </code>{" "}
                  file or paste raw source to audit sender authentication, relay hops, deceptive links, hidden HTML, and social engineering.
                </p>
                <div className="flex flex-wrap gap-2 pt-1">
                  {CAPABILITIES.map((cap) => (
                    <span
                      key={cap}
                      className="rounded-md border border-[#232A3B] bg-[#0E121B]/80 px-2.5 py-1 font-mono text-[11px] text-[#CBD5E1] backdrop-blur-sm"
                    >
                      {cap}
                    </span>
                  ))}
                </div>
              </div>

              {/* 2-Column Grid */}
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
                {/* Left Column: Tactile Intake Card */}
                <div className="space-y-5 rounded-2xl border border-white/10 bg-[#0D1117]/[0.92] p-6 backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_8px_32px_rgba(0,0,0,0.45)] lg:col-span-7">
                  {/* Segmented Mode Switcher */}
                  <div className="inline-flex rounded-xl border border-[#232A3B] bg-[#080B11] p-1">
                    <button
                      type="button"
                      onClick={() => setActiveTab("upload")}
                      className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-medium transition ${
                        activeTab === "upload"
                          ? "bg-[#1A2030] text-white shadow-sm"
                          : "text-[#94A3B8] hover:text-white"
                      }`}
                    >
                      <FileUp className="h-3.5 w-3.5" />
                      Upload .EML File
                    </button>
                    <button
                      type="button"
                      onClick={() => setActiveTab("paste")}
                      className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-medium transition ${
                        activeTab === "paste"
                          ? "bg-[#1A2030] text-white shadow-sm"
                          : "text-[#94A3B8] hover:text-white"
                      }`}
                    >
                      <ClipboardPaste className="h-3.5 w-3.5" />
                      Paste Raw Source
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
                      className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 px-6 py-11 text-center transition duration-150 ${
                        dragActive
                          ? "scale-[1.005] border-solid border-[#60A5FA] bg-[#141C2F]/80"
                          : "border-dashed border-[#2A3244] bg-[#080B11]/75 hover:border-[#475569] hover:bg-[#0B0F18]/90"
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
                      <div className="mb-3.5 flex h-12 w-12 items-center justify-center rounded-full border border-[#2A3244] bg-[#141925] text-[#F1F5F9] shadow-sm">
                        <MailSearch className="h-5 w-5" />
                      </div>
                      <p className="text-sm font-semibold text-[#F1F5F9]">
                        Drop an <code className="font-mono text-xs">.eml</code> file here, or click to browse
                      </p>
                      <p className="mt-1 font-mono text-xs text-[#94A3B8]">
                        .eml · RFC 822
                      </p>
                      <div className="mt-5 inline-flex items-center gap-1.5 rounded-full border border-[#232A3B] bg-[#0E121B] px-3 py-1 text-[11px] text-[#94A3B8]">
                        <Lock className="h-3 w-3 text-emerald-400" />
                        Read-only in memory · Scripts, images, and links are never executed
                      </div>
                    </div>
                  ) : (
                    <div className="space-y-3">
                      <div className="overflow-hidden rounded-xl border border-[#232A3B] bg-[#080B11]/90">
                        <div className="flex items-center justify-between border-b border-[#232A3B] bg-[#0B0E16] px-3.5 py-2 font-mono text-[11px] text-[#94A3B8]">
                          <span>RFC 822 / Raw Headers + Body</span>
                          <div className="flex items-center gap-3">
                            <span className="tabular-nums">
                              {rawEmail.length.toLocaleString()} chars
                            </span>
                            {rawEmail.length > 0 && (
                              <button
                                type="button"
                                onClick={() => setRawEmail("")}
                                className="text-[#CBD5E1] underline underline-offset-2 hover:text-white"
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
                          className="w-full resize-y bg-transparent p-3.5 font-mono text-xs text-[#F1F5F9] placeholder:text-[#64748B] focus:outline-none"
                        />
                      </div>

                      <div className="flex items-center justify-between gap-3">
                        <span className="hidden font-mono text-[11px] text-[#94A3B8] sm:inline">
                          Tip: Press Ctrl/⌘ + Enter to scan
                        </span>
                        <button
                          type="button"
                          disabled={loading}
                          onClick={handlePasteAnalyze}
                          className="ml-auto inline-flex items-center gap-2 rounded-xl bg-[#F1F5F9] px-4 py-2 text-xs font-semibold text-[#07090E] shadow-sm transition hover:bg-white disabled:opacity-50"
                        >
                          Run Forensic Scan →
                        </button>
                      </div>
                    </div>
                  )}
                </div>

                {/* Right Column: Test Evidence Dossier */}
                <div className="overflow-hidden rounded-2xl border border-white/10 bg-[#0D1117]/[0.92] backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_8px_32px_rgba(0,0,0,0.45)] lg:col-span-5">
                  <div className="border-b border-[#232A3B] bg-[#080B11]/80 px-5 py-4">
                    <div className="flex items-center justify-between gap-2">
                      <h2 className="text-sm font-semibold text-[#F1F5F9]">
                        Test Evidence Samples
                      </h2>
                      <span className="rounded border border-[#2A3244] bg-[#141925] px-2 py-0.5 font-mono text-[11px] font-medium text-[#CBD5E1]">
                        {samples.length || 5} .eml
                      </span>
                    </div>
                    <p className="mt-0.5 text-xs text-[#94A3B8]">
                      Benign synthetic attack files for instant verification
                    </p>
                  </div>

                  {samplesError && (
                    <div className="m-4 rounded-xl border border-amber-500/30 bg-[#17120B]/[0.95] p-3 text-xs text-amber-200">
                      {samplesError}
                    </div>
                  )}

                  <div className="divide-y divide-[#1E2536]">
                    {samples.map((s) => {
                      const meta = getSampleRiskMeta(s.expected_risk);
                      const RiskIcon = meta.Icon;
                      return (
                        <button
                          key={s.name}
                          type="button"
                          disabled={loading}
                          onClick={() => void handleSampleClick(s.name)}
                          className="group relative flex w-full items-start justify-between gap-3 py-3.5 pl-5 pr-4 text-left transition-colors hover:bg-white/5 disabled:opacity-50"
                        >
                          {/* 3px Left Severity Accent Bar */}
                          <span
                            className={`absolute bottom-0 left-0 top-0 w-[3px] ${meta.bar}`}
                            aria-hidden="true"
                          />

                          <div className="min-w-0 space-y-1">
                            <div className="text-sm font-semibold text-[#F1F5F9]">
                              {s.title}
                            </div>
                            <p className="line-clamp-1 text-xs text-[#94A3B8]">
                              {s.description}
                            </p>
                            <span className="inline-block rounded border border-[#232A3B] bg-[#080B11] px-1.5 py-0.5 font-mono text-[11px] text-[#94A3B8]">
                              {s.name}
                            </span>
                          </div>

                          <div className="flex shrink-0 items-center gap-2 pt-0.5">
                            <span
                              className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${meta.pill}`}
                            >
                              <RiskIcon className="h-3 w-3" />
                              {s.expected_risk}
                            </span>
                            <ArrowRight className="h-3.5 w-3.5 text-[#94A3B8] transition-transform group-hover:translate-x-0.5 group-hover:text-white" />
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>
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
