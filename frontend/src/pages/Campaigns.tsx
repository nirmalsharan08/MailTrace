import { useEffect, useState } from "react";
import { getCampaigns } from "../api/client";
import { type Campaign } from "../types";

export function CampaignsPage() {
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getCampaigns().then(setCampaigns).finally(() => setLoading(false));
  }, []);

  return (
    <div className="page campaigns-page">
      <h2>Campaigns</h2>
      {loading ? (
        <div className="loading">Loading campaigns...</div>
      ) : campaigns.length === 0 ? (
        <p>No campaigns detected yet.</p>
      ) : (
        <div className="campaigns-list">
          {campaigns.map((c) => (
            <div key={c.id} className="campaign-card">
              <h3>{c.name}</h3>
              <p className="campaign-summary">
                {c.email_count} emails | Created: {new Date(c.created_at).toLocaleDateString()}
              </p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}