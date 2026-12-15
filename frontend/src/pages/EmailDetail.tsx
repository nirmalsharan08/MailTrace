import L from "leaflet";
import React, { useEffect, useMemo, useRef, useState } from "react";
import { MapContainer, Marker, Polyline, Popup, TileLayer } from "react-leaflet";
import { useLocation, useNavigate, useParams } from "react-router-dom";

import {
  getEmail,
  getEmailReportPdf,
  parseReason,
  type AnalysisResponse,
  type AttachmentResult,
  type AuthResults,
  type DomainIntelDetail,
  type EmailDetail,
  type Hop,
  type IpIntel,
  type Signal,
  type UrlResult,
} from "../api/client";
import { ScoreGauge } from "../components/ScoreGauge";
import { SeverityChip } from "../components/SeverityChip";
import { VerdictBadge } from "../components/VerdictBadge";

delete (L.Icon.Default.prototype as unknown as Record<string, unknown>).iconRetinaUrl;
delete (L.Icon.Default.prototype as unknown as Record<string, unknown>).iconUrl;

const createNumberedMarkerIcon = (color: string, label: string) =>
  L.divIcon({
    className: "custom-marker-icon",
    html: `<div style="width:24px;height:24px;border-radius:50%;background:${color};border:2px solid #fff;color:#fff;font-size:11px;font-weight:700;display:flex;align-items:center;justify-content:center;box-shadow:0 2px 6px rgba(0,0,0,0.45);">${label}</div>`,
    iconSize: [24, 24],
    iconAnchor: [12, 12],
  });

type EmailData = Partial<AnalysisResponse> & Partial<EmailDetail>;

function getHopCoords(hop: Hop): { lat?: number; lon?: number } {
  const lat = hop.lat ?? hop.geo?.lat ?? hop.geo_json?.lat ?? hop.geo_json?.location?.lat;
  const lon = hop.lon ?? hop.geo?.lon ?? hop.geo_json?.lon ?? hop.geo_json?.location?.lon;
  return {
    lat: typeof lat === "number" ? lat : undefined,
    lon: typeof lon === "number" ? lon : undefined,
  };
}

export function EmailDetailPage() {
  const { id } = useParams<{ id: string }>();
  const location = useLocation();
  const navigate = useNavigate();

  const [email, setEmail] = useState<EmailData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [downloadingPdf, setDownloadingPdf] = useState(false);
  const mapRef = useRef<L.Map | null>(null);

  useEffect(() => {
    let active = true;

    async function load() {
      const stateResult = (location.state as { result?: AnalysisResponse } | null)?.result;
      if (stateResult && active) {
        setEmail(stateResult);
        setLoading(false);
      }

      const targetId = id || stateResult?.sha256;
      if (!targetId) {
        if (active) setLoading(false);
        return;
      }

      try {
        const detail = await getEmail(targetId);
        if (active) {
          setEmail((prev) => ({ ...(prev || {}), ...detail }));
          setError(null);
        }
      } catch (e) {
        console.error("Failed to load email:", e);
        if (active && !stateResult) {
          setError("Email not found or failed to load.");
        }
      } finally {
        if (active) setLoading(false);
      }
    }

    load();
    return () => {
      active = false;
    };
  }, [id, location.state]);

  const traceHops: Hop[] = useMemo(() => {
    if (!email) return [];
    if (Array.isArray(email.hops) && email.hops.length > 0) return email.hops;
    if (Array.isArray(email.origin_hops)) return email.origin_hops;
    return [];
  }, [email]);

  const ipIntelMap = useMemo(() => {
    const map = new Map<string, IpIntel>();
    for (const item of email?.ip_intel || []) {
      if (item.ip) map.set(item.ip, item);
    }
    return map;
  }, [email?.ip_intel]);

  const polylinePath = useMemo(() => {
    return traceHops
      .map((h) => getHopCoords(h))
      .filter((c): c is { lat: number; lon: number } => c.lat !== undefined && c.lon !== undefined)
      .map((c) => [c.lat, c.lon] as [number, number]);
  }, [traceHops]);

  const mapCenter: [number, number] = useMemo(() => {
    if (polylinePath.length > 0) return polylinePath[0];
    return [20.0, 0.0];
  }, [polylinePath]);

  const verdict = useMemo(() => {
    if (!email) return "unknown";
    if (typeof email.verdict === "string") return email.verdict;
    return "unknown";
  }, [email]);

  const score = useMemo(() => {
    if (!email) return 0;
    if (typeof email.risk_score === "number") return email.risk_score;
    if (typeof email.score === "number") return email.score;
    return 0;
  }, [email]);

  const confidence = email?.confidence ?? 0;
  const traceConfidence = email?.trace_confidence ?? 0.5;
  const originAssessment = email?.origin_assessment ?? "unknown";
  const sha256 = email?.sha256 || (email?.id ? String(email.id) : "");

  const auth: AuthResults | undefined = email?.auth || email?.auth_result || undefined;

  const displayReasons = useMemo(() => {
    const signals = email?.signals || [];
    const positiveSignals = signals.filter(
      (s: Signal) => !s.signal_reduction && s.severity !== "info"
    );
    if (positiveSignals.length > 0) {
      return positiveSignals.map((s) => ({
        severity: s.severity,
        reason: s.evidence,
        category: s.category,
      }));
    }
    const rawReasons = email?.reasons || [];
    return rawReasons.map((r) => ({ ...parseReason(r), category: "signal" }));
  }, [email]);

  const domainIntel: DomainIntelDetail[] = email?.domain_intel || [];
  const urlResults: UrlResult[] = email?.url_results || [];
  const attachments: AttachmentResult[] =
    email?.attachments || (email?.parsed as { attachments?: AttachmentResult[] } | undefined)?.attachments || [];
  const mlResult = email?.ml_result;
  const becPatterns = email?.bec_patterns || [];

  const verifiedSet = useMemo(() => new Set(email?.verified_region || []), [email?.verified_region]);

  const handleDownloadPdf = async () => {
    if (!sha256) return;
    setDownloadingPdf(true);
    try {
      const blob = await getEmailReportPdf(sha256);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `forensic-report-${sha256.slice(0, 12)}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      console.error("Download failed:", e);
    } finally {
      setDownloadingPdf(false);
    }
  };

  if (loading) {
    return (
      <div className="page email-detail-page">
        <div className="loading">
          <span className="spinner" style={{ marginRight: "8px" }} />
          Loading forensic analysis...
        </div>
      </div>
    );
  }

  if (error || !email) {
    return (
      <div className="page email-detail-page">
        <div className="error-alert">{error || "Email not found."}</div>
        <button className="btn btn-secondary" onClick={() => navigate("/dashboard")}>
          Back to Dashboard
        </button>
      </div>
    );
  }

  const fromDisplay = email.from_display || email.parsed?.from_display || "";
  const fromAddr = email.from_addr || email.parsed?.from_addr || "";
  const replyTo = email.reply_to || email.parsed?.reply_to || "";
  const returnPath = email.return_path || email.parsed?.return_path || "";
  const subject = email.subject || email.parsed?.subject || "(No Subject)";
  const messageId = email.message_id || email.parsed?.message_id || "N/A";

  return (
    <div className="page email-detail-page">
      <div className="page-header-row">
        <h2>Email Forensic Detail</h2>
        <div className="actions-bar" style={{ marginTop: 0 }}>
          <button onClick={() => navigate(-1)}>Back</button>
          {sha256 && (
            <>
              <button onClick={handleDownloadPdf} disabled={downloadingPdf}>
                {downloadingPdf ? "Generating PDF..." : "Download Forensic Report (PDF)"}
              </button>
              <button
                onClick={() =>
                  navigate(email.campaign_id ? `/graph?campaign=${email.campaign_id}` : "/graph")
                }
              >
                View in Graph
              </button>
            </>
          )}
        </div>
      </div>

      {/* Verdict Banner */}
      <div className="verdict-banner">
        <ScoreGauge score={score} />
        <div style={{ flex: 1, minWidth: "240px" }}>
          <VerdictBadge verdict={verdict} score={score} confidence={confidence} />
          <div className="origin-assessment-row">
            <span>
              <strong>Origin Assessment:</strong>{" "}
              {originAssessment.replace(/_/g, " ").replace(/\b\w/g, (l) => l.toUpperCase())}
            </span>
            <span>
              <strong>Trace Confidence:</strong> {Math.round(traceConfidence * 100)}%
            </span>
            {email.campaign_id && (
              <span>
                <strong>Campaign:</strong>{" "}
                <button
                  className="inline-link-btn"
                  onClick={() => navigate(`/campaigns?id=${email.campaign_id}`)}
                >
                  Campaign #{email.campaign_id}
                </button>
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Why Flagged */}
      <div className="details-section">
        <h3>Why Flagged</h3>
        {displayReasons.length > 0 ? (
          <div className="signals-list" style={{ marginBottom: 0 }}>
            {displayReasons.map((p, i) => (
              <div key={i} className="signal-item">
                <SeverityChip severity={p.severity} label={p.severity.toUpperCase()} />
                <span className="signal-evidence">{p.reason}</span>
              </div>
            ))}
          </div>
        ) : (
          <p className="muted-text">No suspicious detection signals triggered.</p>
        )}
      </div>

      {/* Auth Panel + Email Metadata */}
      <div className="two-col-grid">
        <div className="details-section">
          <h3>Authentication</h3>
          {auth ? (
            <>
              <div className="auth-badges">
                <span
                  className={`auth-badge ${
                    auth.spf === "pass" ? "pass" : auth.spf === "fail" ? "fail" : "neutral"
                  }`}
                >
                  SPF: {auth.spf.toUpperCase()} {auth.spf_aligned ? "(Aligned)" : ""}
                </span>
                <span
                  className={`auth-badge ${
                    auth.dkim === "pass" ? "pass" : auth.dkim === "fail" ? "fail" : "neutral"
                  }`}
                >
                  DKIM: {auth.dkim.toUpperCase()} {auth.dkim_aligned ? "(Aligned)" : ""}
                </span>
                <span
                  className={`auth-badge ${
                    auth.dmarc === "pass" ? "pass" : auth.dmarc === "fail" ? "fail" : "neutral"
                  }`}
                >
                  DMARC: {auth.dmarc.toUpperCase()}
                </span>
              </div>
              <div className="auth-meta-grid">
                <div><strong>SPF Domain:</strong> {auth.spf_domain || "N/A"}</div>
                <div><strong>DKIM Domain:</strong> {auth.dkim_domain || "N/A"}</div>
                <div><strong>DMARC Policy:</strong> {auth.dmarc_policy || "none"}</div>
              </div>
            </>
          ) : (
            <p className="muted-text">No authentication data available.</p>
          )}
        </div>

        <div className="details-section">
          <h3>Email Metadata</h3>
          <div className="info-grid">
            <div className="info-item">
              <strong>From:</strong>{" "}
              {fromDisplay && fromAddr && fromDisplay !== fromAddr
                ? `${fromDisplay} <${fromAddr}>`
                : fromAddr || fromDisplay || "N/A"}
            </div>
            <div className="info-item">
              <strong>Subject:</strong> {subject}
            </div>
            <div className="info-item">
              <strong>Reply-To:</strong> {replyTo || "Not set"}
            </div>
            <div className="info-item">
              <strong>Return-Path:</strong> {returnPath || "N/A"}
            </div>
            <div className="info-item">
              <strong>Message-ID:</strong> <code>{messageId}</code>
            </div>
            <div className="info-item">
              <strong>SHA-256:</strong> <code>{sha256.slice(0, 24)}...</code>
            </div>
          </div>
        </div>
      </div>

      {/* Origin Trace Map */}
      {traceHops.length > 0 && (
        <div className="details-section">
          <h3>Origin Trace Map</h3>
          <div className="trace-map-container">
            {polylinePath.length === 0 ? (
              <div className="no-hops-message">
                No public hops with geolocation coordinates available to plot.
              </div>
            ) : (
              <MapContainer
                center={mapCenter}
                zoom={2}
                style={{ height: "320px", width: "100%", borderRadius: "8px" }}
                ref={mapRef}
                whenReady={() => {
                  if (mapRef.current) {
                    setTimeout(() => mapRef.current?.invalidateSize(), 50);
                  }
                }}
              >
                <TileLayer
                  attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
                  url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
                />
                {traceHops.map((hop, i) => {
                  const { lat, lon } = getHopCoords(hop);
                  if (lat === undefined || lon === undefined) return null;
                  const intel = hop.from_ip ? ipIntelMap.get(hop.from_ip) : undefined;
                  const isTor = hop.is_tor_exit || intel?.is_tor_exit;
                  const isVpn = hop.is_vpn_proxy || intel?.is_vpn_proxy;
                  const isVerified =
                    hop.is_trusted ||
                    (hop.from_ip ? verifiedSet.has(hop.from_ip) : false) ||
                    verifiedSet.has(hop.from_host);

                  let color = "#f59e0b"; // claimed/unverified
                  if (hop.is_private) color = "#3b82f6";
                  else if (isTor || isVpn || hop.is_suspicious) color = "#ef4444";
                  else if (isVerified) color = "#22c55e";

                  const city = hop.city || hop.geo_json?.city || intel?.geo?.city || "";
                  const country = hop.country || hop.geo_json?.country || intel?.geo?.country || "";
                  const asnOrg = hop.asn_org || hop.geo_json?.asn_org || intel?.asn_org || "";
                  const asn = hop.asn || hop.geo_json?.asn || intel?.asn || "";

                  return (
                    <Marker
                      key={i}
                      position={[lat, lon]}
                      icon={createNumberedMarkerIcon(color, String((hop.index ?? i) + 1))}
                    >
                      <Popup>
                        <div style={{ color: "#0f172a", fontSize: "12px", lineHeight: 1.5 }}>
                          <strong>Hop #{(hop.index ?? i) + 1}</strong> ({isVerified ? "Verified" : "Claimed"})
                          <br />
                          From: {hop.from_host || "unknown"} {hop.from_ip ? `[${hop.from_ip}]` : ""}
                          <br />
                          By: {hop.by_host || "unknown"}
                          <br />
                          Location: {[city, country].filter(Boolean).join(", ") || "Unknown"}
                          <br />
                          Network: {[asn, asnOrg].filter(Boolean).join(" ") || "Unknown"}
                        </div>
                      </Popup>
                    </Marker>
                  );
                })}
                {polylinePath.length > 1 && (
                  <Polyline positions={polylinePath} pathOptions={{ color: "#38bdf8", weight: 3 }} />
                )}
              </MapContainer>
            )}

            <div className="trace-legend">
              <div className="legend-row">
                <span><span className="legend-color" style={{ backgroundColor: "#22c55e" }} /> Verified hop (trusted relay)</span>
                <span><span className="legend-color" style={{ backgroundColor: "#f59e0b" }} /> Claimed hop (unverified)</span>
                <span><span className="legend-color" style={{ backgroundColor: "#ef4444" }} /> Suspicious / Tor / VPN</span>
                <span><span className="legend-color" style={{ backgroundColor: "#3b82f6" }} /> Private IP</span>
              </div>
              <p className="muted-text" style={{ marginTop: "8px" }}>
                <strong>Trace Confidence:</strong> {Math.round(traceConfidence * 100)}% — IP geolocation reflects
                network infrastructure (datacenter/VPN/exit node), not physical actor identity.
              </p>
            </div>
          </div>

          {/* Hop Table */}
          <h4 style={{ marginTop: "16px", marginBottom: "8px" }}>Received Hop Chain (Oldest to Newest)</h4>
          <table className="data-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Timestamp</th>
                <th>From Host</th>
                <th>IP</th>
                <th>By Host</th>
                <th>Location / ASN</th>
                <th>Flags</th>
              </tr>
            </thead>
            <tbody>
              {traceHops.map((hop, i) => {
                const intel = hop.from_ip ? ipIntelMap.get(hop.from_ip) : undefined;
                const flags: string[] = [];
                if (hop.is_private) flags.push("Private");
                if (hop.is_trusted) flags.push("Trusted");
                if (hop.is_suspicious) flags.push("Suspicious");
                if (hop.is_tor_exit || intel?.is_tor_exit) flags.push("Tor Exit");
                if (hop.is_vpn_proxy || intel?.is_vpn_proxy) flags.push("VPN/Proxy");
                if (hop.is_cloud || intel?.is_cloud) flags.push("Cloud");
                const country = hop.country || hop.geo_json?.country || intel?.geo?.country;
                const city = hop.city || hop.geo_json?.city || intel?.geo?.city;
                const asnOrg = hop.asn_org || hop.geo_json?.asn_org || intel?.asn_org;
                return (
                  <tr key={i}>
                    <td>{(hop.index ?? i) + 1}</td>
                    <td>{hop.timestamp_str || hop.timestamp || "N/A"}</td>
                    <td><code>{hop.from_host || "N/A"}</code></td>
                    <td><code>{hop.from_ip || "N/A"}</code></td>
                    <td><code>{hop.by_host || "N/A"}</code></td>
                    <td>
                      {[city, country].filter(Boolean).join(", ") || "—"}
                      {asnOrg ? ` (${asnOrg})` : ""}
                    </td>
                    <td>
                      <div className="tag-row">
                        {flags.length > 0
                          ? flags.map((f) => (
                              <SeverityChip
                                key={f}
                                severity={
                                  f === "Tor Exit" || f === "Suspicious"
                                    ? "high"
                                    : f === "VPN/Proxy" || f === "Cloud"
                                      ? "med"
                                      : "info"
                                }
                                label={f}
                              />
                            ))
                          : "—"}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Domain Intelligence */}
      <div className="details-section">
        <h3>Domain Intelligence</h3>
        {domainIntel.length > 0 ? (
          <div className="domain-cards-grid">
            {domainIntel.map((d) => (
              <div key={d.domain} className={`domain-card ${d.is_lookalike ? "lookalike" : ""}`}>
                <div className="domain-card-header">
                  <strong>{d.domain}</strong>
                  {d.is_lookalike && (
                    <SeverityChip severity="high" label={`Lookalike: ${d.lookalike_match || "Brand"}`} />
                  )}
                </div>
                <div className="domain-card-meta">
                  <div>
                    <strong>Age:</strong>{" "}
                    {d.age_days !== null && d.age_days !== undefined ? `${d.age_days} days` : "Unknown"}
                  </div>
                  <div><strong>Registrar:</strong> {d.registrar || "Unknown"}</div>
                  <div>
                    <strong>MX:</strong>{" "}
                    {d.mx_records && d.mx_records.length > 0 ? d.mx_records.join(", ") : "None / Offline"}
                  </div>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <p className="muted-text">No domain intelligence records available.</p>
        )}
      </div>

      {/* Links & Attachments */}
      <div className="two-col-grid">
        <div className="details-section">
          <h3>Extracted Links ({urlResults.length})</h3>
          {urlResults.length > 0 ? (
            <table className="data-table">
              <thead>
                <tr>
                  <th>URL</th>
                  <th>Anchor</th>
                  <th>Flags</th>
                </tr>
              </thead>
              <tbody>
                {urlResults.map((u, i) => (
                  <tr key={i}>
                    <td><code className="break-all">{u.url}</code></td>
                    <td>{u.anchor_text || "—"}</td>
                    <td>
                      <div className="tag-row">
                        {u.flags && u.flags.length > 0
                          ? u.flags.map((f) => (
                              <SeverityChip
                                key={f}
                                severity={
                                  f === "fake_login_page" || f === "anchor_mismatch" || f === "dangerous_uri"
                                    ? "high"
                                    : f === "http" || f === "bare"
                                      ? "info"
                                      : "med"
                                }
                                label={f}
                              />
                            ))
                          : "Clean"}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="muted-text">No URLs found in message body.</p>
          )}
        </div>

        <div className="details-section">
          <h3>Attachments ({attachments.length})</h3>
          {attachments.length > 0 ? (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Filename</th>
                  <th>MIME Type</th>
                  <th>SHA-256</th>
                  <th>Flags</th>
                </tr>
              </thead>
              <tbody>
                {attachments.map((a, i) => (
                  <tr key={i}>
                    <td><strong>{a.filename}</strong></td>
                    <td><code>{a.content_type}</code></td>
                    <td><code>{a.sha256 ? `${a.sha256.slice(0, 12)}...` : "N/A"}</code></td>
                    <td>
                      <div className="tag-row">
                        {a.flags && a.flags.length > 0
                          ? a.flags.map((f) => <SeverityChip key={f} severity="high" label={f} />)
                          : "None"}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="muted-text">No attachments present.</p>
          )}
        </div>
      </div>

      {/* Content Analysis */}
      <div className="details-section">
        <h3>Content &amp; Social Engineering Analysis</h3>
        <div className="two-col-grid">
          <div>
            <h4 style={{ marginBottom: "8px" }}>ML Classification</h4>
            {mlResult ? (
              <>
                <p style={{ marginBottom: "8px" }}>
                  Predicted Class: <strong>{mlResult.label.toUpperCase()}</strong>
                </p>
                <div className="prob-bars">
                  {Object.entries(mlResult.probabilities || {}).map(([cls, prob]) => (
                    <div key={cls} className="prob-row">
                      <span className="prob-label">{cls}</span>
                      <div className="prob-track">
                        <div
                          className="prob-fill"
                          style={{
                            width: `${Math.round(prob * 100)}%`,
                            backgroundColor: cls === "phishing" ? "#ef4444" : "#22c55e",
                          }}
                        />
                      </div>
                      <span className="prob-pct">{Math.round(prob * 100)}%</span>
                    </div>
                  ))}
                </div>
                {mlResult.top_terms && mlResult.top_terms.length > 0 && (
                  <div style={{ marginTop: "12px" }}>
                    <strong>Top Contributing Terms:</strong>
                    <div className="tag-row" style={{ marginTop: "6px" }}>
                      {mlResult.top_terms.map((t) => (
                        <span key={t} className="term-chip">{t}</span>
                      ))}
                    </div>
                  </div>
                )}
              </>
            ) : (
              <p className="muted-text">No ML classification details stored.</p>
            )}
          </div>

          <div>
            <h4 style={{ marginBottom: "8px" }}>BEC &amp; Social Engineering Patterns</h4>
            {becPatterns.length > 0 ? (
              <div className="tag-row">
                {becPatterns.map((p, i) => (
                  <SeverityChip
                    key={i}
                    severity="med"
                    label={typeof p === "string" ? p : p.type.replace(/_/g, " ")}
                  />
                ))}
              </div>
            ) : (
              <p className="muted-text">No BEC patterns detected.</p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
