import axios from "axios";
import type {
  AuditEntry,
  AuditVerifyResponse,
  AnalysisRequest,
  AnalysisResponse,
  AuthResults,
  Campaign,
  EmailDetail,
  GraphResponse,
  Hop,
  Stats,
  HealthResponse,
  Signal,
  AuthResultDetail,
  OriginHop,
  IpIntel,
  DomainIntelDetail,
  UrlResult,
  ParsedReason,
  Severity,
} from "../types";

export const api = axios.create({
  baseURL: "/api",
  timeout: 30000,
});

// Helper to parse reason strings like "Domain looks like brand 'hdfc' [Severity.high]"
export function parseReason(reason: string): ParsedReason {
  const match = reason.match(/\[Severity\.(info|low|med|high)\]$/);
  return {
    reason: match ? reason.replace(/\s*\[Severity\.(?:info|low|med|high)\]$/, '') : reason,
    severity: match ? (match[1] as Severity) : 'low'
  };
}

// Helper to convert string array reasons to Signal objects
export function reasonsToSignals(reasons: string[]): Signal[] {
  return reasons.map(r => {
    const parsed = parseReason(r);
    return {
      name: parsed.reason.split(':')[0] || 'Signal',
      severity: parsed.severity,
      weight: parsed.severity === 'high' ? 1.0 : parsed.severity === 'med' ? 0.6 : parsed.severity === 'low' ? 0.25 : 0,
      evidence: parsed.reason,
      category: 'analysis'
    };
  });
}

// Interceptor to add timestamp to requests
api.interceptors.request.use((config) => {
  config.headers["X-Requested-At"] = new Date().toISOString();
  return config;
});

// Re-export types that need to be available
export type {
  HealthResponse,
  AnalysisRequest,
  AnalysisResponse,
  EmailDetail,
  AuthResults,
  Hop,
  Stats,
  Campaign,
  GraphResponse,
  AuditEntry,
  AuditVerifyResponse,
  Signal,
  AuthResultDetail,
  OriginHop,
  IpIntel,
  DomainIntelDetail,
  UrlResult,
  ParsedReason,
  Severity,
};

// Health endpoint
export async function getHealth(): Promise<HealthResponse> {
  const { data } = await api.get<HealthResponse>("/health");
  return data;
}

// Analyze interface and response
export async function analyzeEmail(request: AnalysisRequest): Promise<AnalysisResponse> {
  const form = new FormData();
  if (request.file) {
    form.append("file", request.file);
  }
  if (request.raw_content) {
    form.append("raw_content", request.raw_content);
  }
  if (request.filename) {
    form.append("filename", request.filename);
  }
  const { data } = await api.post<AnalysisResponse>("/analyze", form);
  return data;
}

export async function analyzeRaw(content: string, filename: string): Promise<AnalysisResponse> {
  return analyzeEmail({ raw_content: content, filename });
}

// Emails endpoints
export async function getEmails(params?: {
  verdict?: string;
  min_score?: number;
  campaign_id?: string;
  limit?: number;
}): Promise<EmailDetail[]> {
  const { data } = await api.get<EmailDetail[]>("/emails", { params });
  return data;
}

export async function getEmail(id: string): Promise<AnalysisResponse> {
  const { data } = await api.get<AnalysisResponse>(`/emails/${id}`);
  return data;
}

export async function getEmailTrace(id: string): Promise<{
  hops: Hop[];
  ip_intel?: Array<{
    ip: string;
    country?: string;
    city?: string;
    asn?: string;
    is_tor?: boolean;
    is_vpn?: boolean;
    is_cloud?: boolean;
  }>;
}> {
  const { data } = await api.get(`/emails/${id}/trace`);
  return data;
}

export async function getEmailReportPdf(id: string): Promise<Blob> {
  const { data } = await api.get(`/emails/${id}/report.pdf`, {
    responseType: "blob",
  });
  return data;
}

// Graph endpoints
export async function getGraph(params?: { campaign?: string | number }): Promise<GraphResponse> {
  // Convert campaign to number if it's a string
  const processedParams: Record<string, string | number> = {};
  if (params?.campaign) {
    processedParams.campaign = typeof params.campaign === 'string'
      ? parseInt(params.campaign, 10)
      : params.campaign;
  }
  const { data } = await api.get<GraphResponse>("/graph", { params: processedParams });
  return data;
}

// Campaign endpoints
export async function getCampaigns(): Promise<Campaign[]> {
  const { data } = await api.get<Campaign[]>("/campaigns");
  return data;
}

export async function getCampaign(id: string): Promise<Campaign & { emails: string[] }> {
  const { data } = await api.get<Campaign & { emails: string[] }>(`/campaigns/${id}`);
  return data;
}

// Stats endpoint
export async function getStats(): Promise<Stats> {
  const { data } = await api.get<Stats>("/stats");
  return data;
}

// Audit endpoint
export async function verifyAudit(): Promise<AuditVerifyResponse> {
  const { data } = await api.get<AuditVerifyResponse>("/audit/verify");
  return data;
}

export async function getAuditLog(): Promise<AuditEntry[]> {
  const { data } = await api.get<AuditEntry[]>("/audit");
  return data;
}

// Sample emails for the dropdown
export const SAMPLE_EMAILS = [
  { value: "legit_newsletter.eml", label: "Legitimate Newsletter" },
  { value: "legit_internal.eml", label: "Internal Email" },
  { value: "phish_bank_lookalike.eml", label: "Bank Lookalike Phishing" },
  { value: "bec_ceo_wire.eml", label: "CEO BEC Wire Request" },
  { value: "spoof_domain.eml", label: "Spoofed Domain" },
  { value: "invoice_malware.eml", label: "Malicious Invoice" },
  { value: "tor_origin.eml", label: "Tor Origin" },
  { value: "campaign_a1.eml", label: "Campaign Email 1" },
  { value: "campaign_a2.eml", label: "Campaign Email 2" },
  { value: "campaign_a3.eml", label: "Campaign Email 3" },
];