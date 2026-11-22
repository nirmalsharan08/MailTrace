import React, { useEffect, useState, useMemo, useRef } from "react";
import { useLocation, useNavigate, useParams } from "react-router-dom";
import { MapContainer, TileLayer, Marker, Polyline, Popup } from "react-leaflet";
import L from "leaflet";

import {
  analyzeEmail,
  reasonsToSignals,
  type AnalysisResponse,
  type GraphResponse,
} from "../api/client";
import { ScoreGauge } from "../components/ScoreGauge";
import { VerdictBadge } from "../components/VerdictBadge";
import { SeverityChip } from "../components/SeverityChip";
import { type Signal, type ParsedReason } from "../types";

// Fix for default marker icons in Leaflet with Vite
delete (L.Icon.Default.prototype as any).iconRetinaUrl;
delete (L.Icon.Default.prototype as any).iconUrl;

// Custom div icon to avoid needing marker image files
const createMarkerIcon = (color: string) => L.divIcon({
  className: 'custom-marker-icon',
  html: `<div style="width: 20px; height: 20px; border-radius: 50%; background: ${color}; border: 3px solid white; box-shadow: 0 2px 4px rgba(0,0,0,0.3);"></div>`,
  iconSize: [20, 20],
  iconAnchor: [10, 10],
});

interface TraceHop {
  index: number;
  from_host: string;
  from_ip?: string;
  by_host?: string;
  timestamp?: string;
  is_private?: boolean;
  is_trusted?: boolean;
  is_suspicious?: boolean;
  geo_json?: any;
  country?: string;
  region?: string;
  city?: string;
  lat?: number;
  lon?: number;
  asn?: string;
  asn_org?: string;
}

interface AuthDetail {
  spf: string;
  dkim: string;
  dmarc: string;
  spf_aligned?: boolean;
  dkim_aligned?: boolean;
  spf_domain?: string;
  dkim_domain?: string;
  dkim_selector?: string;
  dmarc_policy?: string;
  flags?: string[];
}

interface EmailDetailResponse {
  id?: number;
  sha256: string;
  received_at?: string;
  subject?: string;
  from_display?: string;
  from_addr?: string;
  return_path?: string;
  reply_to?: string | null;
  message_id?: string;
  verdict?: string;
  risk_score?: number;
  confidence?: number;
  campaign_id?: number | null;
  hops?: TraceHop[];
  auth?: AuthDetail;
  auth_result?: AuthDetail;
  summary?: {
    verdict?: string;
    score?: number;
    confidence?: number;
    origin_assessment?: string;
    trace_confidence?: number;
    reasons?: string[];
    ip_intel?: any[];
  };
  trace_confidence?: number;
  reasons?: string[];
  to?: string;
  cc?: string;
  signals?: Signal[];
}

type EmailData = AnalysisResponse | EmailDetailResponse;

interface MapPoint {
  lat: number;
  lon: number;
  [key: string]: any;
}

export function EmailDetailPage() {
  const { id } = useParams<{ id: string }>();
  const location = useLocation();
  const navigate = useNavigate();

  const [email, setEmail] = useState<EmailData | null>(null);
  const [loading, setLoading] = useState(true);
  const mapRef = useRef<L.Map | null>(null);

  // Get trace hops from combined data (moved to top, null-safe)
  const traceHops = useMemo<TraceHop[]>(() => {
    if (!email) return [];
    if ('hops' in email && Array.isArray(email.hops)) {
      return email.hops as TraceHop[];
    }
    return [];
  }, [email]);

  // Map center based on first hop location or default (moved to top, null-safe)
  const mapCenter = useMemo((): [number, number] => {
    const firstHop = traceHops[0];
    if (firstHop?.lat !== undefined && firstHop?.lon !== undefined) {
      return [firstHop.lat, firstHop.lon];
    }
    if (firstHop?.geo_json?.location?.lat !== undefined && firstHop?.geo_json?.location?.lon !== undefined) {
      return [firstHop.geo_json.location.lat, firstHop.geo_json.location.lon];
    }
    return [20.0, 0]; // Default center
  }, [traceHops]);

  // Generate polyline from hops (moved to top, null-safe)
  const polylinePath = useMemo(() => {
    return (traceHops ?? [])
      .filter((h): h is TraceHop & { lat: number; lon: number } =>
        h.lat !== undefined && h.lon !== undefined
      )
      .map((h) => [h.lat, h.lon] as [number, number]);
  }, [traceHops]);

  // Convert backend reasons to signals for display (moved to top, null-safe)
  const signals: Signal[] = useMemo(() => {
    if (!email) return [];
    if ('signals' in email && Array.isArray(email.signals)) {
      return email.signals as Signal[];
    }
    if ('reasons' in email && Array.isArray(email.reasons)) {
      return reasonsToSignals(email.reasons as string[]);
    }
    if ('summary' in email && email.summary && 'reasons' in email.summary) {
      return reasonsToSignals(email.summary.reasons as string[]);
    }
    return [];
  }, [email]);

  // Parse reasons for display (moved to top, null-safe)
  const parsedReasons: ParsedReason[] = useMemo(() => {
    if (!email) return [];
    const reasons: string[] = [];
    if ('reasons' in email && email.reasons) {
      reasons.push(...email.reasons);
    }
    if ('summary' in email && email.summary && 'reasons' in email.summary && email.summary.reasons) {
      reasons.push(...(email.summary.reasons as string[]));
    }
    if (!reasons.length) return [];
    return reasons.map((r: string) => {
      const match = r.match(/\[Severity\.(info|low|med|high)\]$/);
      return {
        reason: match ? r.replace(/\s*\[Severity\.(?:info|low|med|high)\]$/, '') : r,
        severity: match ? (match[1] as 'info' | 'low' | 'med' | 'high') : 'low'
      };
    });
  }, [email]);

  // Get verdict from appropriate field (moved to top, null-safe)
  const verdict = useMemo(() => {
    if (!email) return 'unknown';
    if ('verdict' in email && typeof email.verdict === 'string') {
      return email.verdict;
    }
    if ('summary' in email && email.summary && 'verdict' in email.summary) {
      return (email.summary as any).verdict || 'unknown';
    }
    return 'unknown';
  }, [email]);

  const score = useMemo(() => {
    if (!email) return 0;
    if ('risk_score' in email && typeof email.risk_score === 'number') {
      return email.risk_score;
    }
    if ('summary' in email && email.summary && 'score' in email.summary) {
      return (email.summary as any).score || 0;
    }
    return 0;
  }, [email]);

  const confidence = useMemo(() => {
    if (!email) return 0;
    if ('confidence' in email && typeof email.confidence === 'number') {
      return email.confidence;
    }
    if ('summary' in email && email.summary && 'confidence' in email.summary) {
      return (email.summary as any).confidence || 0;
    }
    return 0;
  }, [email]);

  // Get trace confidence (moved to top, null-safe)
  const traceConfidence = useMemo(() => {
    if (!email) return 0.5;
    return ('trace_confidence' in email && email.trace_confidence !== undefined)
      ? email.trace_confidence
      : ('summary' in email && email.summary && 'trace_confidence' in email.summary)
        ? (email.summary as any).trace_confidence
        : 0.5;
  }, [email]);

  // Get origin assessment (moved to top, null-safe)
  const originAssessment = useMemo(() => {
    if (!email) return 'unknown';
    return ('origin_assessment' in email && email.origin_assessment)
      ? (email as AnalysisResponse).origin_assessment!
      : ('summary' in email && email.summary && 'origin_assessment' in email.summary)
        ? (email.summary as any).origin_assessment
        : 'unknown';
  }, [email]);

  // Get summary text (moved to top, null-safe)
  const summaryText = useMemo(() => {
    if (!email) return '';
    return ('summary' in email && email.summary && 'summary' in email.summary)
      ? (email.summary as any).summary
      : '';
  }, [email]);

  // Get sha256 for PDF/download (moved to top, null-safe)
  const sha256 = useMemo(() => {
    if (!email) return '';
    return 'sha256' in email && email.sha256 ? email.sha256 :
           ('id' in email ? String(email.id) : '');
  }, [email]);

  // Get auth from appropriate field (moved to top, null-safe)
  const auth = email ?
    (('auth' in email && email.auth) ? email.auth :
     ('auth_result' in email && (email as any).auth_result ? (email as any).auth_result : undefined))
    : undefined;

  // Get verdict label (moved after hooks, uses verdict from useMemo)
  const verdictLabel = verdict?.includes('high-risk')
    ? verdict.replace('high-risk', '').trim().toLowerCase()
    : verdict || 'unknown';

  useEffect(() => {
    // If passed via state from analyze
    if (location.state?.result) {
      const result = location.state.result as AnalysisResponse;
      setEmail(result);
      // Fetch additional details from GET endpoint for full trace data
      fetchFullDetails(result.sha256);
      setLoading(false);
      return;
    }

    if (id) {
      loadEmail(id);
    }
  }, [id, location.state]);

  const loadEmail = async (emailId: string) => {
    try {
      const response = await fetch(`/api/emails/${emailId}`);
      if (!response.ok) throw new Error("Email not found");
      const data = await response.json();
      setEmail(data);
    } catch (e) {
      console.error("Failed to load email:", e);
      navigate("/dashboard");
    } finally {
      setLoading(false);
    }
  };

  const fetchFullDetails = async (sha256: string) => {
    try {
      const response = await fetch(`/api/emails/${sha256}`);
      if (response.ok) {
        const data = await response.json();
        setEmail(prev => ({
          ...prev,
          ...data,
          // Merge with existing analysis result
        } as EmailData));
      }
    } catch (e) {
      console.error("Failed to fetch full details:", e);
    }
  };

  const handleDownloadPdf = async () => {
    if (!email) return;
    const sha256 = ('sha256' in email && email.sha256) ? email.sha256 : ('id' in email ? email.id : '');
    if (!sha256) return;
    try {
      const response = await fetch(`/api/emails/${sha256}/report.pdf`);
      if (!response.ok) throw new Error("Failed to get PDF");
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `mailtrace-${sha256}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      console.error("Download failed:", e);
    }
  };

  if (loading) {
    return (
      <div className="page email-detail-page">
        <div className="loading">Loading email...</div>
      </div>
    );
  }

  if (!email) {
    return (
      <div className="page email-detail-page">
        <p>Email not found.</p>
      </div>
    );
  }

  return (
    <div className="page email-detail-page">
      {/* Verdict Banner */}
      <div className="verdict-banner">
        <ScoreGauge score={score} />
        <VerdictBadge
          verdict={verdictLabel}
          score={score}
          confidence={confidence}
        />
        {summaryText && <p className="summary">{summaryText}</p>}
      </div>

      {/* Why Flagged */}
      <div className="details-section">
        <h3>Why Flagged</h3>
        <div className="signals-list">
          {parsedReasons.map((p, i) => (
            <div key={i} className="signal-item">
              <SeverityChip severity={p.severity} label={p.severity.toUpperCase()} />
              <span className="signal-evidence">{p.reason}</span>
            </div>
          ))}
        </div>
      </div>

      {/* Auth Panel */}
      {auth && (
        <div className="details-section">
          <h3>Authentication</h3>
          <div className="auth-badges">
            <span className={`auth-badge ${auth.spf === "pass" ? "pass" : auth.spf === "none" ? "neutral" : auth.spf === "fail" ? "fail" : auth.spf}`}>
              SPF: {auth.spf} {auth.spf_aligned && "✓"}
            </span>
            <span className={`auth-badge ${auth.dkim === "pass" ? "pass" : auth.dkim === "none" ? "neutral" : auth.dkim === "fail" ? "fail" : auth.dkim}`}>
              DKIM: {auth.dkim} {auth.dkim_aligned && "✓"}
            </span>
            <span className={`auth-badge ${auth.dmarc === "pass" ? "pass" : auth.dmarc === "none" ? "neutral" : auth.dmarc === "fail" ? "fail" : auth.dmarc}`}>
              DMARC: {auth.dmarc}
            </span>
          </div>
        </div>
      )}

      {/* Email Info */}
      <div className="details-section">
        <h3>Email Details</h3>
        <div className="info-grid">
          <div className="info-item">
            <strong>From:</strong> {('from_display' in email && email.from_display) || ('from_addr' in email && email.from_addr) ?
              `${'from_display' in email ? email.from_display : ''} <${'from_addr' in email ? email.from_addr : ''}>`.replace(/<>/, '').trim() :
              'N/A'}
          </div>
          {'reply_to' in email && email.reply_to && (
            <div className="info-item">
              <strong>Reply-To:</strong> {(email as EmailDetailResponse).reply_to}
            </div>
          )}
          <div className="info-item">
            <strong>Subject:</strong> {'subject' in email && email.subject ? email.subject : 'N/A'}
          </div>
          <div className="info-item">
            <strong>Message-ID:</strong> {'message_id' in email && email.message_id ? email.message_id : 'N/A'}
          </div>
          <div className="info-item">
            <strong>SHA-256:</strong> <code>{('sha256' in email && email.sha256) ? email.sha256.substring(0, 16) : ''}...</code>
          </div>
        </div>
      </div>

      {/* Trace Map */}
      {traceHops.length > 0 && (
        <div className="details-section">
          <h3>Origin Trace</h3>
          <div className="trace-map-container" style={{ overflow: "hidden" }}>
            {polylinePath.length === 0 ? (
              <div className="no-hops-message" style={{ padding: "40px", textAlign: "center", color: "var(--text-muted)" }}>
                No public hops with geolocation data to display on map.
              </div>
            ) : (
              <MapContainer
                center={mapCenter}
                zoom={2}
                style={{ height: "300px", width: "100%", borderRadius: "8px" }}
                ref={mapRef}
                whenReady={() => {
                  // Ensure map renders correctly after container is shown
                  if (mapRef.current) {
                    setTimeout(() => mapRef.current!.invalidateSize(), 0);
                  }
                }}
              >
                <TileLayer
                  attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
                  url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
                />

                {/* Verified region markers (green) */}
                {traceHops.map((hop, i) => {
                  const isPrivate = hop.is_private;
                  const lat = hop.lat || hop.geo_json?.location?.lat;
                  const lon = hop.lon || hop.geo_json?.location?.lon;

                  if (typeof lat !== 'number' || typeof lon !== 'number') return null;

                  // Determine marker color
                  let color = "#f59e0b"; // claimed/unverified (orange)
                  if (isPrivate) color = "#3b82f6"; // private (blue)
                  else if (hop.is_trusted) color = "#22c55e"; // verified (green)
                  else if (hop.is_suspicious) color = "#ef4444"; // suspicious (red)

                  return (
                    <React.Fragment key={i}>
                      <Marker
                        position={[lat, lon]}
                        icon={createMarkerIcon(color)}
                      >
                        <Popup>
                          <div>
                            <strong>Hop {hop.index !== undefined ? hop.index : i + 1}</strong>
                            <br />
                            {`From: ${hop.from_host}${hop.from_ip ? ` [${hop.from_ip}]` : ''}`}
                            <br />
                            {`By: ${hop.by_host || 'unknown'}`}
                            <br />
                            {hop.city ? `${hop.city}, ${hop.country || hop.geo_json?.country || ''}` : (hop.geo_json?.country || '')}
                            <br />
                            {hop.asn_org || hop.geo_json?.asn_org}
                            <br />
                            {isPrivate && <span className="severity-chip" style={{ backgroundColor: "#3b82f6" }}>Private</span>}
                            {hop.is_suspicious && <span className="severity-chip" style={{ backgroundColor: "#ef4444" }}>Suspicious</span>}
                          </div>
                        </Popup>
                      </Marker>
                    </React.Fragment>
                  );
                })}

                {/* Polyline connecting hops */}
                {polylinePath.length > 1 && (
                  <Polyline positions={polylinePath} pathOptions={{ color: "#64748b", weight: 3 }}>
                    <Popup>Trace Path</Popup>
                  </Polyline>
                )}
              </MapContainer>
            )}

            <div className="trace-legend">
              <p><strong>Legend:</strong></p>
              <ul>
                <li><span className="legend-color" style={{ backgroundColor: "#22c55e" }}></span> Verified hop (trusted source)</li>
                <li><span className="legend-color" style={{ backgroundColor: "#f59e0b" }}></span> Claimed hop (unverified)</li>
                <li><span className="legend-color" style={{ backgroundColor: "#ef4444" }}></span> Suspicious (Tor/VPN/Cloud)</li>
                <li><span className="legend-color" style={{ backgroundColor: "#3b82f6" }}></span> Private IP</li>
              </ul>
              <p><strong>Trace Confidence:</strong> {Math.round(traceConfidence * 100)}% - Geolocation is probabilistic, not certain.</p>
            </div>
          </div>
        </div>
      )}

      {/* Origin Assessment */}
      {originAssessment && (
        <div className="details-section">
          <h3>Origin Assessment</h3>
          <p>{originAssessment.replace(/_/g, ' ').replace(/\b\w/g, (l: string) => l.toUpperCase())}</p>
          <p>Confidence: {Math.round(confidence * 100)}%</p>
        </div>
      )}

      {/* Actions */}
      <div className="actions-bar">
        <button onClick={() => navigate(-1)}>← Back</button>
        {sha256 && (
          <>
            <button onClick={handleDownloadPdf}>📥 Download PDF Report</button>
            <button onClick={() => window.location.hash = `#/graph`}>📊 View in Graph</button>
          </>
        )}
      </div>
    </div>
  );
}