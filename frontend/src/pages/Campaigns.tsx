import cytoscape from "cytoscape";
import { useEffect, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { getCampaign, getCampaigns, type Campaign, type CampaignDetail } from "../api/client";
import { ScoreGauge } from "../components/ScoreGauge";
import { SeverityChip } from "../components/SeverityChip";

export function CampaignsPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [selectedCampaign, setSelectedCampaign] = useState<CampaignDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const miniGraphRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    getCampaigns()
      .then((list) => {
        setCampaigns(list);
        const idParam = searchParams.get("id");
        if (idParam) {
          const found = list.find((c) => String(c.id) === idParam);
          if (found) loadCampaignDetail(found);
        }
      })
      .catch((e) => {
        console.error("Failed to load campaigns:", e);
        setError("Failed to load campaigns.");
      })
      .finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const loadCampaignDetail = async (campaign: Campaign) => {
    setLoadingDetail(true);
    setError(null);
    try {
      const detail = await getCampaign(campaign.id);
      setSelectedCampaign(detail);
      setSearchParams({ id: String(campaign.id) });
    } catch (e) {
      console.error("Failed to load campaign detail:", e);
      setError("Failed to load campaign details.");
    } finally {
      setLoadingDetail(false);
    }
  };

  const clearSelection = () => {
    setSelectedCampaign(null);
    setSearchParams({});
  };

  useEffect(() => {
    if (!selectedCampaign?.graph || !miniGraphRef.current) return;
    const rawNodes = selectedCampaign.graph.elements?.nodes || selectedCampaign.graph.nodes || [];
    const rawEdges = selectedCampaign.graph.elements?.edges || selectedCampaign.graph.edges || [];
    if (rawNodes.length === 0) return;

    const elements = [
      ...rawNodes.map((n: any) => (n.data ? n : { data: n })),
      ...rawEdges.map((e: any) => (e.data ? e : { data: e })),
    ];

    const cy = cytoscape({
      container: miniGraphRef.current,
      elements,
      style: [
        {
          selector: "node",
          style: {
            label: "data(label)",
            "background-color": (ele: any) => {
              const t = ele.data("type");
              if (t === "email") return "#ef4444";
              if (t === "ip") return "#10b981";
              if (t === "domain") return "#f59e0b";
              if (t === "url") return "#8b5cf6";
              return "#3b82f6";
            },
            color: "#f8fafc",
            "font-size": "10px",
            "text-outline-width": 2,
            "text-outline-color": "#0f172a",
            width: 24,
            height: 24,
          },
        },
        {
          selector: "edge",
          style: {
            width: 1.5,
            "line-color": "#64748b",
            "target-arrow-color": "#64748b",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
          },
        },
      ],
      layout: { name: "cose", animate: false, padding: 20, fit: true },
    });

    return () => cy.destroy();
  }, [selectedCampaign]);

  if (loading) {
    return (
      <div className="page campaigns-page">
        <h2>Campaigns</h2>
        <div className="loading">Loading campaigns...</div>
      </div>
    );
  }

  if (selectedCampaign) {
    const members = selectedCampaign.members || selectedCampaign.emails || [];
    const sharedIocs = selectedCampaign.shared_iocs || [];

    return (
      <div className="page campaigns-page campaign-detail">
        <div className="campaign-header">
          <h2>{selectedCampaign.name}</h2>
          <div style={{ display: "flex", gap: "8px" }}>
            <button
              className="btn"
              onClick={() => navigate(`/graph?campaign=${selectedCampaign.id}`)}
            >
              Open in Graph Explorer
            </button>
            <button className="btn btn-secondary" onClick={clearSelection}>
              Back to Campaigns
            </button>
          </div>
        </div>

        {loadingDetail && <div className="loading">Refreshing campaign...</div>}

        <div className="campaign-info">
          <div className="stat-card">
            <h3>Member Emails</h3>
            <div className="stat-value">{selectedCampaign.member_count ?? members.length}</div>
          </div>
          <div className="stat-card">
            <h3>Shared IOCs</h3>
            <div className="stat-value">{sharedIocs.length}</div>
          </div>
          <div className="stat-card">
            <h3>Created</h3>
            <div className="stat-value" style={{ fontSize: "20px" }}>
              {new Date(selectedCampaign.created_at).toLocaleDateString()}
            </div>
          </div>
        </div>

        <div className="details-section">
          <h3>Shared Indicators of Compromise</h3>
          {sharedIocs.length > 0 ? (
            <table className="iocs-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Value</th>
                </tr>
              </thead>
              <tbody>
                {sharedIocs.map((ioc, i) => (
                  <tr key={i}>
                    <td><SeverityChip severity="high" label={ioc.type} /></td>
                    <td><code>{ioc.value}</code></td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="muted-text">No shared IOCs recorded across campaign members.</p>
          )}
        </div>

        <div className="details-section">
          <h3>Member Emails</h3>
          {members.length > 0 ? (
            <table className="emails-table clickable-table">
              <thead>
                <tr>
                  <th>Subject</th>
                  <th>Sender</th>
                  <th>Score</th>
                  <th>Verdict</th>
                </tr>
              </thead>
              <tbody>
                {members.map((email) => (
                  <tr
                    key={email.sha256 || String(email.id)}
                    onClick={() => navigate(`/email/${email.sha256 || email.id}`)}
                  >
                    <td>{email.subject || "(No Subject)"}</td>
                    <td>{email.from_display || email.from_addr}</td>
                    <td><ScoreGauge score={email.risk_score || 0} size={52} /></td>
                    <td>
                      <SeverityChip
                        severity={
                          email.risk_score >= 75
                            ? "high"
                            : email.risk_score >= 25
                              ? "med"
                              : "low"
                        }
                        label={(email.verdict || "unknown").replace(/_/g, " ")}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="muted-text">No member emails found.</p>
          )}
        </div>

        <div className="details-section">
          <h3>Campaign IOC Graph</h3>
          <div ref={miniGraphRef} className="mini-graph-container" />
        </div>
      </div>
    );
  }

  return (
    <div className="page campaigns-page">
      <h2>Campaigns</h2>
      {error && <div className="error-alert">{error}</div>}
      {campaigns.length === 0 ? (
        <div className="details-section">
          <p>No campaigns detected yet.</p>
          <p className="muted-text">
            Campaigns are automatically formed when multiple emails share strong indicators of
            compromise (origin IP, Reply-To, attachment hash, or link domain).
          </p>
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
                <span className="stat-value">{c.email_count || 0}</span>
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
