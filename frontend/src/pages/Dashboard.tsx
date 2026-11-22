import { useEffect, useState, useMemo } from "react";
import { useNavigate } from "react-router-dom";
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer,
  LineChart, Line, CartesianGrid,
  PieChart, Pie, Cell, Legend,
} from "recharts";
import { getStats, getEmails } from "../api/client";
import { type Stats, type EmailDetail } from "../types";
import { ScoreGauge } from "../components/ScoreGauge";
import { VerdictBadge } from "../components/VerdictBadge";
import { SeverityChip } from "../components/SeverityChip";

const VERDICT_COLORS = {
  legitimate: "#22c55e",
  suspicious: "#f59e0b",
  "likely phishing": "#f97316",
  "high-risk": "#ef4444",
};

interface CountryData {
  country: string;
  count: number;
  flag?: string;
}

export function DashboardPage() {
  const navigate = useNavigate();
  const [stats, setStats] = useState<Stats | null>(null);
  const [recentEmails, setRecentEmails] = useState<EmailDetail[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    async function loadDashboard() {
      try {
        const [statsData, emails] = await Promise.all([
          getStats(),
          getEmails({ limit: 50 }),
        ]);
        setStats(statsData);
        setRecentEmails(emails);
      } catch (e) {
        console.error("Failed to load dashboard:", e);
        setError("Failed to load dashboard data. Please try again.");
      } finally {
        setLoading(false);
      }
    }
    loadDashboard();
  }, []);

  const verdictCounts = stats?.verdict_counts || {};
  const totalEmails = stats?.total_emails || 0;
  // Use hyphenated keys matching backend response (high-risk, likely phishing)
  const highRisk = verdictCounts["high-risk"] || 0;
  const suspicious = verdictCounts.suspicious || 0;
  const legit = verdictCounts.legitimate || 0;
  const likelyPhishing = verdictCounts["likely phishing"] || 0;

  // Prepare chart data
  const verdictData = [
    { name: "Legitimate", value: legit, fill: VERDICT_COLORS.legitimate },
    { name: "Suspicious", value: suspicious, fill: VERDICT_COLORS.suspicious },
    { name: "Likely Phishing", value: likelyPhishing, fill: VERDICT_COLORS["likely phishing"] },
    { name: "High Risk", value: highRisk, fill: VERDICT_COLORS["high-risk"] },
  ].filter((item) => item.value > 0);

  const timelineData = useMemo(() => {
    if (!stats?.timeline) return [];
    return stats.timeline.slice(-10).map(t => ({
      date: new Date(t.date).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }),
      count: t.count
    }));
  }, [stats?.timeline]);

  const countryData = useMemo((): CountryData[] => {
    if (!stats?.top_countries) return [];
    return stats.top_countries.slice(0, 10).map(c => ({
      country: c.country,
      count: c.count,
    }));
  }, [stats?.top_countries]);

  if (loading) {
    return (
      <div className="page dashboard-page">
        <h2>Dashboard</h2>
        <div className="loading">
          <span className="spinner" style={{ marginRight: "8px" }} />
          Loading statistics...
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="page dashboard-page">
        <h2>Dashboard</h2>
        <div className="error-alert">{error}</div>
      </div>
    );
  }

  const highRiskEmails = recentEmails
    .filter((e) => e.risk_score >= 50)
    .sort((a, b) => b.risk_score - a.risk_score)
    .slice(0, 10);

  return (
    <div className="page dashboard-page">
      <h2>Dashboard</h2>

      {/* Stats Cards */}
      <div className="stats-grid">
        <div className="stat-card">
          <h3>Total Analyzed</h3>
          <div className="stat-value">{totalEmails}</div>
        </div>
        <div className="stat-card high-risk">
          <h3>High Risk</h3>
          <div className="stat-value">{highRisk}</div>
        </div>
        <div className="stat-card">
          <h3>Suspicious</h3>
          <div className="stat-value">{suspicious}</div>
        </div>
        <div className="stat-card legit">
          <h3>Legitimate</h3>
          <div className="stat-value">{legit}</div>
        </div>
      </div>

      {/* Verdict Donut */}
      <div className="section">
        <h3>Verdict Distribution</h3>
        {verdictData.length > 0 ? (
          <div className="chart-container">
            <ResponsiveContainer width="100%" height={250}>
              <PieChart>
                <Pie
                  data={verdictData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  outerRadius={80}
                  labelLine={false}
                  label={({ name, value }) => `${name}: ${value}`}
                >
                  {verdictData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.fill} />
                  ))}
                </Pie>
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <div className="chart-placeholder">No data available</div>
        )}
      </div>

      {/* Top Countries Bar Chart */}
      <div className="section">
        <h3>Top Origin Countries</h3>
        {countryData.length > 0 ? (
          <div className="chart-container">
            <ResponsiveContainer width="100%" height={250}>
              <BarChart data={countryData} layout="vertical">
                <XAxis type="number" />
                <YAxis type="category" dataKey="country" width={80} />
                <Tooltip />
                <Bar dataKey="count" fill="#3b82f6" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <div className="chart-placeholder">No country data available</div>
        )}
      </div>

      {/* Timeline Line Chart */}
      <div className="section">
        <h3>Emails Analyzed (Last 10 Days)</h3>
        {timelineData.length > 0 ? (
          <div className="chart-container">
            <ResponsiveContainer width="100%" height={200}>
              <LineChart data={timelineData}>
                <CartesianGrid strokeDasharray="3 3" />
                <XAxis dataKey="date" />
                <YAxis />
                <Tooltip />
                <Line type="monotone" dataKey="count" stroke="#3b82f6" strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <div className="chart-placeholder">No timeline data available</div>
        )}
      </div>

      {/* Quick Actions */}
      <div className="section">
        <h3>Quick Actions</h3>
        <div style={{ display: "flex", gap: "16px", flexWrap: "wrap" }}>
          <button
            onClick={() => navigate("/analyze")}
            style={{
              padding: "12px 24px",
              borderRadius: "8px",
              border: "none",
              backgroundColor: "var(--accent-blue)",
              color: "white",
              cursor: "pointer",
              fontSize: "14px",
              fontWeight: 500,
            }}
          >
            📧 Analyze Email
          </button>
          <button
            onClick={() => navigate("/graph")}
            style={{
              padding: "12px 24px",
              borderRadius: "8px",
              border: "none",
              backgroundColor: "var(--bg-secondary)",
              color: "var(--text-primary)",
              cursor: "pointer",
              fontSize: "14px",
              fontWeight: 500,
            }}
          >
            🔍 View Graph Explorer
          </button>
        </div>
      </div>

      {/* Recent High-Risk Emails */}
      <div className="section">
        <h3>Recent High-Risk Emails</h3>
        {highRiskEmails.length > 0 ? (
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
              {highRiskEmails.map((email) => (
                <tr
                  key={email.id}
                  onClick={() => window.location.href = `#/email/${email.sha256 || email.id}`}
                >
                  <td>{email.subject}</td>
                  <td>{email.from_display || email.from_addr}</td>
                  <td>
                    <ScoreGauge score={email.risk_score} size={60} />
                  </td>
                  <td>
                    <SeverityChip
                      severity={email.risk_score >= 75 ? "high" : "med"}
                      label={email.verdict.replace(/_/g, " ")}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <p>No high-risk emails in recent analysis.</p>
        )}
      </div>
    </div>
  );
}