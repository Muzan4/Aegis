export type RiskBand = "Low" | "Medium" | "High";

export type TacticType = "Urgency" | "Authority" | "Credential/Payment" | "Isolation";

export interface SampleItem {
  name: string;
  title: string;
  description: string;
  expected_risk: string;
}

export interface TriggeredRule {
  points: number;
  category: string;
  forensic_detail: string;
  simple_explanation: string;
}

export interface AuthMechanism {
  status: string;
  domain: string;
  aligned: boolean;
}

export interface SmtpHop {
  hop_index: number;
  from_host: string;
  by_host: string;
  with_protocol: string;
  timestamp: string | null;
  delay_seconds: number | null;
  raw: string;
}

export interface HeaderForensics {
  from_address: string;
  from_domain: string;
  reply_to_address: string;
  reply_to_domain: string;
  return_path_address: string;
  return_path_domain: string;
  reply_to_mismatch: boolean;
  return_path_mismatch: boolean;
  authentication: {
    spf: AuthMechanism;
    dkim: AuthMechanism;
    dmarc: AuthMechanism;
    raw: string;
  };
  hops: SmtpHop[];
}

export interface LookalikeMatch {
  brand: string;
  brand_domain: string;
  similarity: number;
  diff_indices: number[];
}

export interface UrlFinding {
  url: string;
  host: string;
  display_text: string;
  source: "html" | "text" | "qr_code";
  display_mismatch: boolean;
  is_punycode: boolean;
  has_homoglyphs: boolean;
  highlight_indices: number[];
  lookalike_match: LookalikeMatch | null;
  redirect_chain: Array<{ url: string; status: number | string }>;
}

export interface DecloakResult {
  zero_width_count: number;
  zero_width_types: string[];
  hidden_css_snippets: Array<{ technique: string; text: string }>;
  tracking_pixels: Array<{ src: string; alt: string }>;
  suspicious_tags: Array<{ location: string; tag: string; snippet: string }>;
  qr_findings: Array<{ filename: string; decoded: string }>;
  qr_urls: string[];
  decloaked_text: string;
}

export interface ManipulationSpan {
  text: string;
  tactic: TacticType;
  start: number;
  end: number;
  confidence: number;
  reason: string;
}

export interface NlpResult {
  model_id: string;
  model_loaded: boolean;
  phishing_probability: number;
  model_label: string;
  spans: ManipulationSpan[];
  tactic_counts: Record<TacticType, number>;
}

export interface AttachmentInfo {
  filename: string;
  content_type: string;
  size: number;
  sha256: string;
  content_id: string;
  is_inline: boolean;
}

export interface AnalysisResponse {
  sha256: string;
  analyzed_at: string;
  size_bytes: number;
  sample_name?: string;
  source?: string;
  summary: {
    score: number;
    risk_band: RiskBand;
    next_step: string;
    category_breakdown: Record<string, number>;
  };
  rules: TriggeredRule[];
  headers: {
    subject: string;
    from: string;
    to: string;
    date: string;
    reply_to: string;
    return_path: string;
    message_id: string;
    all: Array<[string, string]>;
    forensics: HeaderForensics;
  };
  urls: UrlFinding[];
  decloak: DecloakResult;
  nlp: NlpResult;
  body: {
    plain_text: string;
    decloaked_text: string;
    raw_html: string;
  };
  attachments: AttachmentInfo[];
}

export type WatcherState = "stopped" | "running" | "error";

export interface WatcherStatus {
  status: WatcherState;
  host: string;
  email: string;
  masked_email: string;
  poll_interval_sec: number;
  scanned_count: number;
  last_checked_utc: string | null;
  error_message: string | null;
  alert_count: number;
}

export interface WatcherStartPayload {
  host?: string;
  email: string;
  app_password: string;
  poll_interval_sec?: number;
}

export interface WatcherAlertSummary {
  id: string;
  received_at: string;
  subject: string;
  from: string;
  risk_score: number;
  risk_band: RiskBand;
  rule_count: number;
}
