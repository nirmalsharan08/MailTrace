import { useEffect, useState, useMemo } from "react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer } from "recharts";
import { getCampaigns, getEmails } from "../api/client";
import { type Campaign, type EmailDetail, type Signal, type GraphNode, type GraphEdge } from "../types";
import { SeverityChip } from "../components/SeverityChip";
import { ScoreGauge } from "../components/ScoreGauge";

interface CampaignDetail {
  id: number | string;
  name: string;
  created_at: string;
  summary?: Record<string, unknown>;
  email_count?: number;
  emails?: EmailDetail[];
  shared_iocs?: Array<{
    type: string;
    value: string;
    count: number;
  }>;
}

export function CampaignsPage() {
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [selectedCampaign, setSelectedCampaign] = useState<CampaignDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);

  useEffect(() => {
    loadCampaigns();
  }, []);

  const loadCampaigns = async () => {
    try {
      const campaignsData = await getCampaigns();
      setCampaigns(campaignsData);
    } catch (e) {
      console.error("Failed to load campaigns:", e);
    } finally {
      setLoading(false);
    }
  };

  const loadCampaignDetail = async (campaign: Campaign) => {
    setLoadingDetail(true);
    try {
      // Get all emails and filter by campaign_id
      const emails = await getEmails({ limit: 100 });
      const campaignIdStr = campaign.id;
      const campaignEmails = emails.filter(e => e.campaign_id?.toString() === campaignIdStr);

      // Calculate shared IOCs
      const iocMap = new Map<string, { type: string; value: string; count: number; emails: string[] }>();

      campaignEmails.forEach(email => {
        // Extract IOCs from email
        const emailId = email.sha256 || String(email.id);
        if (email.reply_to) {
          const key = `email:${email.reply_to}`;
          if (!iocMap.has(key)) {
            iocMap.set(key, { type: 'email', value: email.reply_to, count: 0, emails: [] });
          }
          const entry = iocMap.get(key)!;
          entry.count++;
          entry.emails.push(emailId);
        }
        if (email.from_addr) {
          const key = `domain:${email.from_addr.split('@')[1]}`;
          if (!iocMap.has(key)) {
            iocMap.set(key, { type: 'domain', value: email.from_addr.split('@')[1], count: 0, emails: [] });
          }
          const entry = iocMap.get(key)!;
          entry.count++;
          entry.emails.push(emailId);
        }
      });

      const sharedIocs = Array.from(iocMap.values())
        .filter(i => i.count > 1)
        .map(i => ({ type: i.type, value: i.value, count: i.count }));

      setSelectedCampaign({
        id: campaign.id,
        name: campaign.name,
        created_at: campaign.created_at,
        summary: campaign.summary,
        email_count: campaignEmails.length,
        emails: campaignEmails,
        shared_iocs: sharedIocs,
      });
    } catch (e) {
      console.error("Failed to load campaign detail:", e);
    } finally {
      setLoadingDetail(false);
    }
  };

  const clearSelection = () => {
    setSelectedCampaign(null);
  };

  if (loading) {
    return (
      <div className="page campaigns-page">
        <h2>Campaigns</h2>
        <div className="loading">Loading campaigns...</div>
      </div>
    );
  }

  // Campaign detail view
  if (selectedCampaign) {
    return (
      <div className="page campaigns-page campaign-detail">
        <div className="campaign-header">
          <h2>{selectedCampaign.name}</h2>
          <button onClick={clearSelection}>← Back to Campaigns</button>
        </div>

        <div className="campaign-info">
          <div className="stat-card">
            <h3>Member Emails</h3>
            <div className="stat-value">{selectedCampaign.email_count || 0}</div>
          </div>
          <div className="stat-card">
            <h3>Shared IOCs</h3>
            <div className="stat-value">{selectedCampaign.shared_iocs?.length || 0}</div>
          </div>
          <div className="stat-card">
            <h3>Created</h3>
            <div className="stat-value">
              {new Date(selectedCampaign.created_at).toLocaleDateString()}
            </div>
          </div>
        </div>

        {/* Shared IOCs */}
        {selectedCampaign.shared_iocs && selectedCampaign.shared_iocs.length > 0 && (
          <div className="section">
            <h3>Shared Indicators of Compromise</h3>
            <table className="iocs-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Value</th>
                  <th>Count</th>
                </tr>
              </thead>
              <tbody>
                {selectedCampaign.shared_iocs.map((ioc, i) => (
                  <tr key={i}>
                    <td><SeverityChip severity="high" label={ioc.type} /></td>
                    <td><code>{ioc.value}</code></td>
                    <td>{ioc.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Member Emails Table */}
        {selectedCampaign.emails && selectedCampaign.emails.length > 0 && (
          <div className="section">
            <h3>Member Emails</h3>
            <table className="emails-table">
              <thead>
                <tr>
                  <th>Subject</th>
                  <th>Sender</th>
                  <th>Score</th>
                  <th>Verdict</th>
                </tr>
              </thead>
              <tbody>
                {selectedCampaign.emails.map((email) => (
                  <tr
                    key={email.sha256 || String(email.id)}
                    onClick={() => window.location.href = `#/email/${email.sha256 || email.id}`}
                  >
                    <td>{email.subject}</td>
                    <td>{email.from_display}</td>
                    <td>
                      <ScoreGauge score={email.risk_score} size={60} />
                    </td>
                    <td>
                      <SeverityChip
                        severity={email.risk_score >= 75 ? "high" : email.risk_score >= 50 ? "med" : "low"}
                        label={email.verdict.replace(/_/g, " ")}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Mini Graph Visualization */}
        <div className="section">
          <h3>Campaign Graph</h3>
          <div className="graph-placeholder">
            <p>Network visualization showing connected emails and shared IOCs</p>
            <p>(Full graph available in Graph Explorer)</p>
          </div>
        </div>
      </div>
    );
  }

  // Campaign list view
  return (
    <div className="page campaigns-page">
      <h2>Campaigns</h2>
      {campaigns.length === 0 ? (
        <div className="section">
          <p>No campaigns detected yet.</p>
          <p>Campaigns are automatically created when multiple emails share indicators of compromise.</p>
        </div>
      ) : (
        <div className="campaigns-grid">
          {campaigns.map((c) => (
            <div
              key={c.id}
              className="campaign-card"
              onClick={() => loadCampaignDetail(c)}
            >
              <h3>{c.name}</h3>
              <div className="campaign-stats">
                <div className="stat-value">{c.email_count || 0}</div>
                <span className="stat-label">emails in campaign</span>
              </div>
              <div className="campaign-meta">
                <span>Created: {new Date(c.created_at).toLocaleDateString()}</span>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}