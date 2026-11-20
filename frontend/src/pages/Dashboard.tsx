import { useEffect, useState } from "react";
import { getStats, getEmails } from "../api/client";
import { type Stats, type EmailDetail } from "../types";
import { ScoreGauge } from "../components/ScoreGauge";
import { VerdictBadge } from "../components/VerdictBadge";
import { SeverityChip } from "../components/SeverityChip";

export function DashboardPage() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [recentEmails, setRecentEmails] = useState<EmailDetail[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function loadDashboard() {
      try {
        const [statsData, emails] = await Promise.all([
          getStats(),
          getEmails({ limit: 10 }),
        ]);
        setStats(statsData);
        setRecentEmails(emails);
      } catch (e) {
        console.error("Failed to load dashboard:", e);
      } finally {
        setLoading(false);
      }
    }
    loadDashboard();
  }, []);

  if (loading) {
    return (
      <div className="page dashboard-page">
        <h2>Dashboard</h2>
        <div className="loading">Loading...</div>
      </div>
    );
  }

  const verdictCounts = stats?.verdict_counts || {};
  const totalEmails = stats?.total_emails || 0;
  const highRisk = verdictCounts.high_risk || 0;
  const suspicious = verdictCounts.suspicious || 0;
  const legit = verdictCounts.legitimate || 0;

  return (
    <div className="page dashboard-page">
      <h2>Dashboard</h2>

      {/* Stats Cards */}
      <div className="stats-grid">
        <div className="stat-card">
          <h3>Total Analyzed</h3>
          <div className="stat-value">{totalEmails}</div>
        </div>
        <div className="stat-card">
          <h3>High Risk</h3>
          <div className="stat-value high-risk">{highRisk}</div>
        </div>
        <div className="stat-card">
          <h3>Suspicious</h3>
          <div className="stat-value">{suspicious}</div>
        </div>
        <div className="stat-card">
          <h3>Legitimate</h3>
          <div className="stat-value legit">{legit}</div>
        </div>
      </div>

      {/* Verdict Donut */}
      <div className="section">
        <h3>Verdict Distribution</h3>
        <div className="donut-chart">
          <ScoreGauge score={(highRisk / totalEmails) * 100 * 4} />
          <div className="donut-legend">
            <div className="legend-item"><span className="dot legit" /> Legitimate: {legit}</div>
            <div className="legend-item"><span className="dot suspicious" /> Suspicious: {suspicious}</div>
            <div className="legend-item"><span className="dot high-risk" /> High Risk: {highRisk}</div>
          </div>
        </div>
      </div>

      {/* Top Countries */}
      <div className="section">
        <h3>Top Origin Countries</h3>
        <div className="countries-list">
          {stats?.top_countries?.slice(0, 5).map((c) => (
            <div key={c.country} className="country-item">
              <span className="country-name">{c.country}</span>
              <span className="country-count">{c.count}</span>
            </div>
          ))}
        </div>
      </div>

      {/* Recent High-Risk Emails */}
      <div className="section">
        <h3>Recent High-Risk Emails</h3>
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
            {recentEmails
              .filter((e) => e.risk_score >= 50)
              .map((email) => (
                <tr key={email.id} onClick={() => window.location.href = `#/email/${email.id}`}>
                  <td>{email.subject}</td>
                  <td>{email.from_display}</td>
                  <td><ScoreGauge score={email.risk_score} size={60} /></td>
                  <td><SeverityChip severity="high" label={email.verdict.replace(/_/g, " ")} /></td>
                </tr>
              ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}