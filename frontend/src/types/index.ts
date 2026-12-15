// API Types for MailTrace frontend

export type Severity = "info" | "low" | "med" | "high";

export interface Signal {
  name: string;
  severity: Severity;
  weight: number;
  evidence: string;
  category: string;
  signal_reduction?: number | null;
}

export interface ParsedReason {
  reason: string;
  severity: Severity;
}

export interface AuthResults {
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
  details_json?: Record<string, unknown> | null;
  flags?: string[];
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
  is_tor_exit?: boolean;
  is_vpn_proxy?: boolean;
  is_cloud?: boolean;
  location?: { lat?: number; lon?: number };
}

export interface Hop {
  index: number;
  from_host: string;
  from_ip?: string;
  from_rdns?: string;
  by_host?: string;
  protocol?: string;
  timestamp?: string;
  timestamp_str?: string;
  is_private?: boolean;
  is_trusted?: boolean;
  is_suspicious?: boolean;
  is_tor_exit?: boolean;
  is_vpn_proxy?: boolean;
  is_cloud?: boolean;
  helo_rdns_match?: boolean;
  geo?: GeoInfo;
  geo_json?: GeoInfo;
  country?: string;
  region?: string;
  city?: string;
  lat?: number;
  lon?: number;
  asn?: string;
  asn_org?: string;
  isp?: string;
  delay_seconds?: number;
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
  age_days?: number | null;
  registrar?: string | null;
  creation_date?: string | null;
  mx_records?: string[];
  is_lookalike?: boolean;
  lookalike_match?: string | null;
}

export interface UrlResult {
  url: string;
  domain?: string;
  anchor_text?: string;
  flags?: string[];
  is_suspicious?: boolean;
}

export interface AttachmentResult {
  filename: string;
  content_type: string;
  size?: number;
  sha256: string;
  flags?: string[];
  is_dangerous?: boolean;
}

export interface MlResult {
  label: string;
  probabilities: Record<string, number>;
  top_terms?: string[];
}

export interface BecPattern {
  type: string;
  evidence: string;
}

export interface EmailDetail {
  id: number | string;
  sha256: string;
  received_at: string;
  subject: string;
  from_display: string;
  from_addr: string;
  return_path: string;
  reply_to: string | null;
  message_id: string;
  to?: string;
  cc?: string;
  verdict: string;
  risk_score: number;
  confidence: number;
  origin_assessment?: string;
  origin_confidence?: number;
  trace_confidence?: number;
  reasons?: string[];
  signals?: Signal[];
  auth?: AuthResults | null;
  auth_result?: AuthResults | null;
  hops?: Hop[];
  ip_intel?: IpIntel[];
  domain_intel?: DomainIntelDetail[];
  url_results?: UrlResult[];
  attachments?: AttachmentResult[];
  ml_result?: MlResult | null;
  bec_patterns?: BecPattern[];
  verified_region?: string[];
  claimed_region?: string[];
  raw_headers?: string;
  campaign_id?: number | null;
  origin_country?: string | null;
  summary?: Record<string, unknown>;
}

export interface Campaign {
  id: number | string;
  name: string;
  created_at: string;
  summary?: Record<string, unknown>;
  email_count?: number;
}

export interface CampaignDetail extends Campaign {
  member_count?: number;
  members?: EmailDetail[];
  emails?: EmailDetail[];
  shared_ips?: string[];
  shared_domains?: string[];
  shared_iocs?: Array<{ type: string; value: string }>;
  graph?: GraphResponse;
}

export interface GraphNodeData {
  id: string;
  sha256?: string;
  email_id?: number;
  type: string;
  risk: number | string;
  size?: number;
  degree?: number;
  label: string;
  full_value?: string;
  verdict?: string;
  [key: string]: unknown;
}

export interface GraphEdgeData {
  source: string;
  target: string;
  relation?: string;
  type?: string;
  [key: string]: unknown;
}

export interface GraphElementNode {
  data: GraphNodeData;
}

export interface GraphElementEdge {
  data: GraphEdgeData;
}

export interface GraphResponse {
  elements?: {
    nodes: Array<GraphElementNode | GraphNodeData>;
    edges: Array<GraphElementEdge | GraphEdgeData>;
  };
  nodes?: Array<GraphElementNode | GraphNodeData>;
  edges?: Array<GraphElementEdge | GraphEdgeData>;
}

export interface Stats {
  total_emails: number;
  verdict_counts: Record<string, number>;
  top_countries?: Array<{ country: string; count: number }>;
  top_asns?: Array<{ asn: string; org?: string; asn_org?: string; count: number }>;
  timeline?: Array<{ date: string; count: number }>;
}

export interface AuditEntry {
  id: string | number;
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
  message?: string;
  total_entries?: number;
  entries_checked?: number;
  error?: string | null;
}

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
  reasons?: string[];
  signals?: Signal[];
  trace_confidence?: number;
  errors?: string[];
  processing_time_ms?: number;
  auth_result?: AuthResults | null;
  origin_hops?: Hop[];
  ip_intel?: IpIntel[];
  domain_intel?: DomainIntelDetail[];
  url_results?: UrlResult[];
  attachments?: AttachmentResult[];
  ml_result?: MlResult | null;
  bec_patterns?: BecPattern[];
  graph?: GraphResponse;
  campaign_id?: number | null;
  parsed?: {
    subject?: string;
    from_display?: string;
    from_addr?: string;
    return_path?: string;
    reply_to?: string;
    message_id?: string;
    to?: string;
    cc?: string;
  };
}

export interface ImapPreset {
  imap_host: string;
  imap_port: number;
  provider: string;
}

export interface MailboxLoginScanRequest {
  email: string;
  password: string;
  imap_host?: string;
  imap_port?: number;
  folder?: string;
  limit?: number;
  replace_existing?: boolean;
  live_checks?: boolean;
}

export interface MailboxScanJob {
  job_id: string;
  email: string;
  imap_host: string;
  folder: string;
  status: "running" | "completed" | "failed";
  total: number;
  processed: number;
  succeeded: number;
  failed: number;
  current_subject: string;
  errors: string[];
  started_at: string;
  finished_at?: string | null;
  verdict_counts: Record<string, number>;
}

export interface MailboxSession {
  connected: boolean;
  email?: string;
  imap_host?: string;
  imap_port?: number;
  folder?: string;
  connected_at?: string;
  last_sync_at?: string | null;
  scanned_count?: number;
  active_job_id?: string;
  job?: MailboxScanJob;
}
