"use client";

import { useCallback, useEffect, useState } from "react";
import {
  AlertCircle,
  ArrowRight,
  ChevronDown,
  ChevronUp,
  Inbox,
  Loader2,
  Lock,
  Radio,
  RefreshCw,
  Square,
} from "lucide-react";
import {
  fetchWatcherAlertDetail,
  fetchWatcherAlerts,
  fetchWatcherStatus,
  pollWatcherNow,
  startWatcher,
  stopWatcher,
} from "@/lib/api";
import type {
  AnalysisResponse,
  WatcherAlertSummary,
  WatcherStatus,
} from "@/types/analysis";

interface InboxWatcherPanelProps {
  onLoadAnalysis: (analysis: AnalysisResponse) => void;
}

export function InboxWatcherPanel({ onLoadAnalysis }: InboxWatcherPanelProps) {
  const [collapsed, setCollapsed] = useState(false);
  const [status, setStatus] = useState<WatcherStatus | null>(null);
  const [alerts, setAlerts] = useState<WatcherAlertSummary[]>([]);
  const [host, setHost] = useState("imap.gmail.com");
  const [email, setEmail] = useState("");
  const [appPassword, setAppPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [pollingNow, setPollingNow] = useState(false);
  const [loadingAlertId, setLoadingAlertId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refreshWatcher = useCallback(async () => {
    try {
      const [s, a] = await Promise.all([
        fetchWatcherStatus(),
        fetchWatcherAlerts(),
      ]);
      setStatus(s);
      setAlerts(a);
      if (s.status === "error" && s.error_message) {
        setError(s.error_message);
      }
    } catch {
      // Backend might be starting up; stay silent on background poll
    }
  }, []);

  useEffect(() => {
    void refreshWatcher();
  }, [refreshWatcher]);

  useEffect(() => {
    if (status?.status !== "running") return;
    const timer = setInterval(() => {
      void refreshWatcher();
    }, 5000);
    return () => clearInterval(timer);
  }, [status?.status, refreshWatcher]);

  const handleConnect = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!email.trim() || !appPassword.trim()) {
      setError("Please enter both your email address and 16-char App Password.");
      return;
    }

    setBusy(true);
    try {
      const nextStatus = await startWatcher({
        host: host.trim() || "imap.gmail.com",
        email: email.trim(),
        app_password: appPassword,
        poll_interval_sec: 15,
      });
      setStatus(nextStatus);
      setAppPassword(""); // Clear from component state immediately
      await refreshWatcher();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to connect to IMAP inbox.");
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setBusy(true);
    setError(null);
    try {
      const nextStatus = await stopWatcher();
      setStatus(nextStatus);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to stop watcher.");
    } finally {
      setBusy(false);
    }
  };

  const handlePollNow = async () => {
    setPollingNow(true);
    setError(null);
    try {
      const nextStatus = await pollWatcherNow();
      setStatus(nextStatus);
      const nextAlerts = await fetchWatcherAlerts();
      setAlerts(nextAlerts);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to poll inbox.");
    } finally {
      setPollingNow(false);
    }
  };

  const handleOpenAlert = async (alertId: string) => {
    setLoadingAlertId(alertId);
    setError(null);
    try {
      const detail = await fetchWatcherAlertDetail(alertId);
      onLoadAnalysis(detail);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load alert details.");
    } finally {
      setLoadingAlertId(null);
    }
  };

  const isRunning = status?.status === "running";

  const getBandBadgeStyle = (band: string) => {
    if (band === "High") {
      return "border-[#FB7185]/35 bg-[#FB7185]/10 text-[#FB7185]";
    }
    if (band === "Medium") {
      return "border-[#FBBF24]/35 bg-[#FBBF24]/10 text-[#FBBF24]";
    }
    return "border-[#34D399]/35 bg-[#34D399]/10 text-[#34D399]";
  };

  const formatTimestamp = (iso: string | null) => {
    if (!iso) return "Pending first poll";
    try {
      return new Date(iso).toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
    } catch {
      return iso;
    }
  };

  return (
    <section
      aria-label="Live Inbox Watcher"
      className="overflow-hidden rounded-2xl border border-white/10 bg-[#080A0F] text-[#F8FAFC] shadow-lg backdrop-blur-md"
    >
      {/* Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 bg-[#0D1117] px-4 py-3 sm:px-5 sm:py-3.5">
        <div className="flex items-center gap-3">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-white/10 bg-[#080A0F] text-[#CBD5E1]">
            <Inbox className="h-4 w-4" />
          </div>
          <div>
            <div className="flex items-center gap-2.5">
              <h2 className="text-sm font-semibold tracking-tight text-[#F8FAFC]">
                Live Inbox Watcher (IMAP)
              </h2>
              {isRunning ? (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-[#34D399]/35 bg-[#34D399]/10 px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#34D399]">
                  <span className="relative flex h-1.5 w-1.5">
                    <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-[#34D399] opacity-75" />
                    <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-[#34D399]" />
                  </span>
                  WATCHING INBOX
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-white/10 bg-white/5 px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                  <Radio className="h-2.5 w-2.5" />
                  {status?.status === "error" ? "ERROR" : "STANDBY"}
                </span>
              )}
            </div>
            <p className="mt-0.5 text-xs text-[#94A3B8]">
              {isRunning
                ? `Monitoring ${status?.masked_email || status?.email} · ${status?.scanned_count ?? 0} scanned · Last checked ${formatTimestamp(status?.last_checked_utc ?? null)}`
                : "Background SSL polling for unseen emails with full SPF/DKIM/DMARC & header inspection"}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          {isRunning && (
            <>
              <button
                type="button"
                disabled={pollingNow || busy}
                onClick={() => void handlePollNow()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-white/10 bg-white/5 px-3 py-1.5 font-mono text-xs font-medium text-[#CBD5E1] transition hover:bg-white/10 hover:text-white disabled:opacity-50"
              >
                <RefreshCw className={`h-3 w-3 ${pollingNow ? "animate-spin" : ""}`} />
                Poll Now
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleStop()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#FB7185]/35 bg-[#FB7185]/10 px-3 py-1.5 font-mono text-xs font-medium text-[#FB7185] transition hover:bg-[#FB7185]/20 disabled:opacity-50"
              >
                <Square className="h-3 w-3 fill-current" />
                Stop Watcher
              </button>
            </>
          )}
          <button
            type="button"
            onClick={() => setCollapsed((prev) => !prev)}
            aria-expanded={!collapsed}
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-white/10 bg-white/5 text-[#94A3B8] transition hover:bg-white/10 hover:text-white"
            title={collapsed ? "Expand watcher panel" : "Collapse watcher panel"}
          >
            {collapsed ? <ChevronDown className="h-4 w-4" /> : <ChevronUp className="h-4 w-4" />}
          </button>
        </div>
      </div>

      {!collapsed && (
        <div className="space-y-4 p-4 sm:p-5">
          {error && (
            <div className="flex items-center gap-2.5 rounded-xl border border-[#FB7185]/35 bg-[#FB7185]/10 px-3.5 py-2.5 text-xs text-[#FB7185]">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {!isRunning ? (
            <form onSubmit={handleConnect} className="space-y-3">
              <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
                <div className="md:col-span-3">
                  <label
                    htmlFor="imap-host"
                    className="mb-1 block font-mono text-[10px] font-semibold uppercase tracking-wider text-[#94A3B8]"
                  >
                    IMAP Host
                  </label>
                  <input
                    id="imap-host"
                    type="text"
                    value={host}
                    onChange={(e) => setHost(e.target.value)}
                    placeholder="imap.gmail.com"
                    className="w-full rounded-lg border border-white/10 bg-[#0D1117] px-3 py-2 font-mono text-xs text-[#F8FAFC] placeholder:text-[#64748B] focus:border-white/30 focus:outline-none"
                  />
                </div>
                <div className="md:col-span-4">
                  <label
                    htmlFor="imap-email"
                    className="mb-1 block font-mono text-[10px] font-semibold uppercase tracking-wider text-[#94A3B8]"
                  >
                    Email Address
                  </label>
                  <input
                    id="imap-email"
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="analyst@gmail.com"
                    autoComplete="username"
                    className="w-full rounded-lg border border-white/10 bg-[#0D1117] px-3 py-2 text-xs text-[#F8FAFC] placeholder:text-[#64748B] focus:border-white/30 focus:outline-none"
                  />
                </div>
                <div className="md:col-span-3">
                  <label
                    htmlFor="imap-password"
                    className="mb-1 block font-mono text-[10px] font-semibold uppercase tracking-wider text-[#94A3B8]"
                  >
                    16-Char App Password
                  </label>
                  <input
                    id="imap-password"
                    type="password"
                    value={appPassword}
                    onChange={(e) => setAppPassword(e.target.value)}
                    placeholder="•••• •••• •••• ••••"
                    autoComplete="current-password"
                    className="w-full rounded-lg border border-white/10 bg-[#0D1117] px-3 py-2 font-mono text-xs text-[#F8FAFC] placeholder:text-[#64748B] focus:border-white/30 focus:outline-none"
                  />
                </div>
                <div className="flex items-end md:col-span-2">
                  <button
                    type="submit"
                    disabled={busy}
                    className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-[#F8FAFC] px-3.5 py-2 text-xs font-semibold text-[#080A0F] transition hover:bg-white/90 disabled:opacity-50"
                  >
                    {busy ? (
                      <>
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        Connecting...
                      </>
                    ) : (
                      "Connect & Watch Inbox"
                    )}
                  </button>
                </div>
              </div>

              <p className="flex items-center gap-1.5 text-[11px] text-[#94A3B8]">
                <Lock className="h-3 w-3 shrink-0 text-[#34D399]" />
                Credentials stay strictly in local server RAM and fetch full RFC-822 `.eml` headers via read-only `BODY.PEEK[]` without altering inbox read state.
              </p>
            </form>
          ) : null}

          {/* Live Analyzed Feed (shown when running or when past alerts exist) */}
          {(isRunning || alerts.length > 0) && (
            <div className="overflow-hidden rounded-xl border border-white/10 bg-[#0D1117]">
              <div className="flex items-center justify-between border-b border-white/10 px-4 py-2.5">
                <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#CBD5E1]">
                  Incoming Inbox Feed
                </span>
                <span className="rounded-full border border-white/10 bg-[#080A0F] px-2 py-0.5 font-mono text-[10px] text-[#94A3B8]">
                  {alerts.length} {alerts.length === 1 ? "message" : "messages"}
                </span>
              </div>

              {alerts.length === 0 ? (
                <div className="px-4 py-6 text-center text-xs text-[#94A3B8]">
                  Watching for new unseen messages (`UNSEEN`) every {status?.poll_interval_sec ?? 15}s...
                </div>
              ) : (
                <div className="divide-y divide-white/10">
                  {alerts.map((alert) => (
                    <button
                      key={alert.id}
                      type="button"
                      disabled={loadingAlertId === alert.id}
                      onClick={() => void handleOpenAlert(alert.id)}
                      className="group flex w-full flex-col items-start justify-between gap-2 px-4 py-3 text-left transition hover:bg-white/[0.04] disabled:opacity-60 sm:flex-row sm:items-center sm:gap-4"
                    >
                      <div className="min-w-0 w-full flex-1 space-y-0.5 sm:w-auto">
                        <div className="flex items-center justify-between gap-2 sm:justify-start">
                          <span className="truncate text-xs font-semibold text-[#F8FAFC]">
                            {alert.subject}
                          </span>
                          <span className="shrink-0 font-mono text-[10px] text-[#64748B]">
                            {formatTimestamp(alert.received_at)}
                          </span>
                        </div>
                        <div className="truncate font-mono text-[11px] text-[#94A3B8]">
                          From: {alert.from} · {alert.rule_count} {alert.rule_count === 1 ? "flag" : "flags"}
                        </div>
                      </div>

                      <div className="flex w-full shrink-0 items-center justify-between gap-2.5 sm:w-auto sm:justify-end">
                        <span
                          className={`rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold tabular-nums ${getBandBadgeStyle(alert.risk_band)}`}
                        >
                          {alert.risk_score}/100 · {alert.risk_band.toUpperCase()}
                        </span>
                        {loadingAlertId === alert.id ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin text-[#94A3B8]" />
                        ) : (
                          <ArrowRight className="h-3.5 w-3.5 text-[#64748B] transition-transform group-hover:translate-x-0.5 group-hover:text-[#F8FAFC]" />
                        )}
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
