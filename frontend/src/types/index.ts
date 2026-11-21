// API Types for MailTrace frontend

export type Verdict =
  | 'legitimate' | 'suspicious' | 'likely_phishing' | 'high_risk'
  | 'spoofed' | 'impersonation' | 'phishing' | 'bec'
  | 'malware_delivery' | 'compromised_account'
  | 'high-risk (legitimate)' | 'high-risk (spoofed)' | 'high-risk (phishing)' | 'high-risk (bec)';

export type Severity = 'info' | 'low' | 'med' | 'high';

export interface Signal {
  name: string;
  severity: Severity;
  weight: number;
  evidence: string;
  category: string;
}

export interface EmailDetail {
  id: string;
  sha256: string;
  received_at: string;
  subject: string;
  from_display: string;
  from_addr: string;
  return_path: string;
  reply_to: string | null;
  message_id: string;
  verdict: string;
  risk_score: number;
  confidence: number;
  summary: string;
  signals: Signal[];
  auth_results?: AuthResults | null;
  hops?: Hop[];
  campaign_id?: number;
}

// Helper type to extract severity from reason string like "text [Severity.high]"
export type ParsedReason = {
  reason: string;
  severity: Severity;
};

export interface AuthResults {
  spf: string;
  dkim: string;
  dmarc: string;
  spf_aligned?: boolean;
  dkim_aligned?: boolean;
  details?: string;
}

export interface Hop {
  index: number;
  from_host: string;
  from_ip?: string;
  by_host: string;
  timestamp?: string;
  is_private?: boolean;
  is_trusted?: boolean;
  is_suspicious?: boolean;
  geo?: GeoInfo;
  delay_seconds?: number;
  // Flags from IP intel
  is_tor?: boolean;
  is_vpn?: boolean;
  is_cloud?: boolean;
}

export interface GeoInfo {
  country?: string;
  region?: string;
  city?: string;
  lat?: number;
  lon?: number;
  asn?: string;
  asn_org?: string;
  country_code?: string;
  timezone?: string;
  source?: string;
  confidence?: number;
  is_tor?: boolean;
  is_vpn?: boolean;
  is_cloud?: boolean;
}

export interface IOC {
  id: string;
  type: 'ip' | 'domain' | 'url' | 'email' | 'asn' | 'hash';
  value: string;
  role?: string;
  first_seen: string;
  last_seen: string;
  intel?: Record<string, unknown>;
}

export interface Campaign {
  id: number | string;
  name: string;
  created_at: string;
  summary?: Record<string, unknown>;
  email_count?: number;
}

export interface GraphNode {
  id: string;
  type: string;
  risk: number;
  size: number;
  label: string;
  [key: string]: unknown;
}

export interface GraphEdge {
  source: string;
  target: string;
  type: string;
  [key: string]: unknown;
}

export interface GraphResponse {
  elements: {
    nodes: GraphNode[];
    edges: GraphEdge[];
  };
  nodes?: GraphNode[];  // Alternative format for backwards compatibility
  edges?: GraphEdge[];  // Alternative format for backwards compatibility
}

export interface Stats {
  total_emails: number;
  verdict_counts: Record<string, number>;
  top_countries?: Array<{country: string; count: number}>;
  top_asns?: Array<{asn: string; org?: string; asn_org?: string; count: number}>;
  timeline?: Array<{date: string; count: number}>;
}

export interface AuditEntry {
  id: string;
  ts: string;
  actor: string;
  action: string;
  email_id?: string | null;
  prev_hash: string;
  entry_hash: string;
}

export interface HealthResponse {
  status: string;
  offline_mode?: boolean;
  version?: string;
}

export interface AuditVerifyResponse {
  valid: boolean;
  entries_checked: number;
  error?: string;
}

// Analysis request/response types - matches backend response exactly
export interface AnalysisRequest {
  file?: File;
  raw_content?: string;
  filename?: string;
}

export interface AnalysisResponse {
  sha256: string;
  verdict: string;
  score: number;
  confidence: number;
  origin_assessment?: string;
  origin_confidence?: number;
  reasons?: string[]; // Simple string array from backend
  signals?: Signal[] | Array<{name: string; severity: string; weight: number; evidence: string; category: string}>;
  trace_confidence?: number;
  errors?: string[];
  processing_time_ms?: number;
  auth_result?: AuthResultDetail;
  origin_hops?: OriginHop[];
  ip_intel?: IpIntel[];
  domain_intel?: DomainIntelDetail[];
  url_results?: UrlResult[];
  graph?: GraphResponse;
  campaign_id?: string;
  // Parsed email fields
  subject?: string;
  from_display?: string;
  from_addr?: string;
  return_path?: string;
  reply_to?: string | null;
  message_id?: string;
  parsed?: any;
  received_at?: string;
}

export interface AuthResultDetail {
  spf: string;
  dkim: string;
  dmarc: string;
  spf_aligned?: boolean;
  dkim_aligned?: boolean;
  spf_domain?: string;
  dkim_domain?: string;
  dkim_selector?: string;
  dmarc_policy?: string;
  dmarc_subdomain_policy?: string;
  dmarc_pct?: number;
  details_json?: any;
}

export interface OriginHop {
  from_host: string;
  from_ip?: string;
  by_host?: string;
  timestamp?: string;
  index?: number;
  is_private?: boolean;
  is_trusted?: boolean;
  is_suspicious?: boolean;
  timestamp_str?: string;
  from_rdns?: string;
  delay_seconds?: number;
  helo_rdns_match?: boolean;
}

export interface IpIntel {
  ip: string;
  geo?: GeoInfo;
  asn?: string;
  asn_org?: string;
  is_private?: boolean;
  is_tor_exit?: boolean;
  is_vpn_proxy?: boolean;
  is_cloud?: boolean;
  flags?: string[];
  confidence?: number;
  source?: string;
}

export interface DomainIntelDetail {
  domain: string;
  age_days?: number;
  registrar?: string;
  creation_date?: string;
  is_lookalike?: boolean;
  lookalike_match?: string;
}

export interface UrlResult {
  url: string;
  domain?: string;
  anchor_text?: string;
  is_suspicious?: boolean;
  redirect_count?: number;
}