import axios from "axios";
import type {
  AnalysisRequest,
  AnalysisResponse,
  AttachmentResult,
  AuditEntry,
  AuditVerifyResponse,
  AuthResults,
  BecPattern,
  Campaign,
  CampaignDetail,
  DomainIntelDetail,
  EmailDetail,
  GraphNodeData,
  GraphResponse,
  HealthResponse,
  Hop,
  ImapPreset,
  IpIntel,
  MailboxLoginScanRequest,
  MailboxScanJob,
  MailboxSession,
  MlResult,
  ParsedReason,
  Severity,
  Signal,
  Stats,
  UrlResult,
} from "../types";

export const api = axios.create({
  baseURL: "/api",
  timeout: 30000,
});

export function parseReason(reason: string): ParsedReason {
  const match = reason.match(/\[(?:Severity\.)?(info|low|med|high)\]$/);
  return {
    reason: match ? reason.replace(/\s*\[(?:Severity\.)?(?:info|low|med|high)\]$/, "") : reason,
    severity: match ? (match[1] as Severity) : "low",
  };
}

export function reasonsToSignals(reasons: string[]): Signal[] {
  return reasons.map((r) => {
    const parsed = parseReason(r);
    return {
      name: parsed.reason.split(":")[0] || "Signal",
      severity: parsed.severity,
      weight:
        parsed.severity === "high"
          ? 1.0
          : parsed.severity === "med"
            ? 0.6
            : parsed.severity === "low"
              ? 0.25
              : 0,
      evidence: parsed.reason,
      category: "analysis",
    };
  });
}

export type {
  AnalysisRequest,
  AnalysisResponse,
  AttachmentResult,
  AuditEntry,
  AuditVerifyResponse,
  AuthResults,
  BecPattern,
  Campaign,
  CampaignDetail,
  DomainIntelDetail,
  EmailDetail,
  GraphNodeData,
  GraphResponse,
  HealthResponse,
  Hop,
  ImapPreset,
  IpIntel,
  MailboxLoginScanRequest,
  MailboxScanJob,
  MailboxSession,
  MlResult,
  ParsedReason,
  Severity,
  Signal,
  Stats,
  UrlResult,
};

export async function getHealth(): Promise<HealthResponse> {
  const { data } = await api.get<HealthResponse>("/health");
  return data;
}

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

export async function getEmails(params?: {
  verdict?: string;
  min_score?: number;
  campaign_id?: string | number;
  limit?: number;
}): Promise<EmailDetail[]> {
  const { data } = await api.get<EmailDetail[]>("/emails", { params });
  return data;
}

export async function getEmail(id: string): Promise<EmailDetail> {
  const { data } = await api.get<EmailDetail>(`/emails/${id}`);
  return data;
}

export async function getEmailTrace(id: string): Promise<{
  hops: Hop[];
  ip_intel?: IpIntel[];
  trace_confidence?: number;
  origin_assessment?: string;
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

export async function getGraph(params?: { campaign?: string | number }): Promise<GraphResponse> {
  const processedParams: Record<string, string | number> = {};
  if (params?.campaign) {
    processedParams.campaign =
      typeof params.campaign === "string" ? parseInt(params.campaign, 10) : params.campaign;
  }
  const { data } = await api.get<GraphResponse>("/graph", { params: processedParams });
  return data;
}

export async function getCampaigns(): Promise<Campaign[]> {
  const { data } = await api.get<Campaign[]>("/campaigns");
  return data;
}

export async function getCampaign(id: string | number): Promise<CampaignDetail> {
  const { data } = await api.get<CampaignDetail>(`/campaigns/${id}`);
  return data;
}

export async function getStats(): Promise<Stats> {
  const { data } = await api.get<Stats>("/stats");
  return data;
}

export async function verifyAudit(): Promise<AuditVerifyResponse> {
  const { data } = await api.get<AuditVerifyResponse>("/audit/verify");
  return data;
}

export async function getAuditLog(): Promise<AuditEntry[]> {
  const { data } = await api.get<AuditEntry[]>("/audit");
  return data;
}

export async function getSamples(): Promise<Array<{ value: string; label: string }>> {
  const { data } = await api.get<Array<{ value: string; label: string }>>("/samples");
  return data;
}

export async function getMailboxProviders(): Promise<{
  imap: boolean;
  google_oauth: boolean;
  google_redirect_uri: string;
}> {
  const { data } = await api.get("/mailbox/providers");
  return data;
}

export async function getGoogleAuthUrl(params?: {
  replace_existing?: boolean;
  live_checks?: boolean;
  limit?: number;
}): Promise<{ auth_url: string }> {
  const { data } = await api.get<{ auth_url: string }>("/mailbox/google/login", { params });
  return data;
}

export async function getImapPreset(email: string): Promise<ImapPreset> {
  const { data } = await api.get<ImapPreset>("/mailbox/preset", { params: { email } });
  return data;
}

export async function getMailboxSession(): Promise<MailboxSession> {
  const { data } = await api.get<MailboxSession>("/mailbox/session");
  return data;
}

export async function loginAndScanMailbox(
  payload: MailboxLoginScanRequest
): Promise<MailboxScanJob> {
  const { data } = await api.post<MailboxScanJob>("/mailbox/login-scan", payload);
  return data;
}

export async function getMailboxScanStatus(jobId: string): Promise<MailboxScanJob> {
  const { data } = await api.get<MailboxScanJob>(`/mailbox/scan/${jobId}`);
  return data;
}

export async function logoutMailbox(): Promise<MailboxSession> {
  const { data } = await api.post<MailboxSession>("/mailbox/logout");
  return data;
}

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
