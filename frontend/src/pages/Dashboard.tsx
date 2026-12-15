import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  getEmails,
  getMailboxScanStatus,
  getMailboxSession,
  getStats,
  logoutMailbox,
  type EmailDetail,
  type MailboxScanJob,
  type MailboxSession,
  type Stats,
} from "../api/client";
import { MailboxLoginModal } from "../components/MailboxLoginModal";
import { ScoreGauge } from "../components/ScoreGauge";
import { SeverityChip } from "../components/SeverityChip";

const VERDICT_COLORS = {
  legitimate: "#22c55e",
  suspicious: "#f59e0b",
  "likely phishing": "#f97316",
  "high-risk": "#ef4444",
};

export function DashboardPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const [stats, setStats] = useState<Stats | null>(null);
  const [recentEmails, setRecentEmails] = useState<EmailDetail[]>([]);
  const [verdictFilter, setVerdictFilter] = useState<string>("all");
  const [countryFilter, setCountryFilter] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const tableSectionRef = useRef<HTMLDivElement | null>(null);

  const [loginModalOpen, setLoginModalOpen] = useState(false);
  const [session, setSession] = useState<MailboxSession>({ connected: false });
  const [activeJob, setActiveJob] = useState<MailboxScanJob | null>(null);

  const loadDashboard = useCallback(async () => {
    try {
      const scanJobParam = searchParams.get("scan_job");
      const oauthErrorParam = searchParams.get("oauth_error");

      const [statsData, emails, sessionData] = await Promise.all([
        getStats(),
        getEmails({ limit: 100 }),
        getMailboxSession().catch(() => ({ connected: false }) as MailboxSession),
      ]);
      setStats(statsData);
      setRecentEmails(emails);
      setSession(sessionData);

      if (oauthErrorParam) {
        setError(oauthErrorParam);
        setSearchParams({});
      } else if (scanJobParam) {
        const jobData = await getMailboxScanStatus(scanJobParam).catch(() => null);
        if (jobData) setActiveJob(jobData);
        setSearchParams({});
      } else if (sessionData.job && sessionData.job.status === "running") {
        setActiveJob(sessionData.job);
      }

      if (!oauthErrorParam) setError(null);
    } catch (e) {
      console.error("Failed to load dashboard:", e);
      setError("Failed to load dashboard data. Verify the backend API is running.");
    } finally {
      setLoading(false);
    }
  }, [searchParams, setSearchParams]);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  // Poll running mailbox scan job and refresh dashboard incrementally
  useEffect(() => {
    if (!activeJob || activeJob.status !== "running") return;

    const interval = setInterval(async () => {
      try {
        const updated = await getMailboxScanStatus(activeJob.job_id);
        setActiveJob(updated);

        if (updated.status !== "running" || updated.processed % 5 === 0) {
          const [statsData, emails] = await Promise.all([getStats(), getEmails({ limit: 100 })]);
          setStats(statsData);
          setRecentEmails(emails);
        }

        if (updated.status !== "running") {
          const sessionData = await getMailboxSession().catch(() => ({ connected: false }));
          setSession(sessionData);
        }
      } catch (e) {
        console.error("Failed to poll scan status:", e);
      }
    }, 1000);

    return () => clearInterval(interval);
  }, [activeJob]);

  const handleScanStarted = (job: MailboxScanJob) => {
    setActiveJob(job);
    setSession({
      connected: true,
      email: job.email,
      imap_host: job.imap_host,
      folder: job.folder,
      active_job_id: job.job_id,
    });
    loadDashboard();
  };

  const handleLogout = async () => {
    await logoutMailbox().catch(() => {});
    setSession({ connected: false });
    setActiveJob(null);
  };

  const verdictCounts = stats?.verdict_counts || {};
  const totalEmails = stats?.total_emails || 0;
  const highRisk = verdictCounts["high-risk"] || 0;
  const suspicious = verdictCounts.suspicious || 0;
  const legit = verdictCounts.legitimate || 0;
  const likelyPhishing = verdictCounts["likely phishing"] || 0;

  const verdictData = [
    { name: "Legitimate", key: "legitimate", value: legit, fill: VERDICT_COLORS.legitimate },
    { name: "Suspicious", key: "suspicious", value: suspicious, fill: VERDICT_COLORS.suspicious },
    { name: "Likely Phishing", key: "likely-phishing", value: likelyPhishing, fill: VERDICT_COLORS["likely phishing"] },
    { name: "High Risk", key: "high-risk-only", value: highRisk, fill: VERDICT_COLORS["high-risk"] },
  ].filter((item) => item.value > 0);

  const timelineData = useMemo(() => {
    if (!stats?.timeline) return [];
    return stats.timeline.slice(-14).map((t) => ({
      date: new Date(t.date).toLocaleDateString(undefined, { month: "short", day: "numeric" }),
      count: t.count,
    }));
  }, [stats?.timeline]);

  const countryData = useMemo(() => {
    if (!stats?.top_countries) return [];
    return stats.top_countries.slice(0, 10).map((c) => ({
      country: c.country,
      count: c.count,
    }));
  }, [stats?.top_countries]);

  const scrollToTable = () => {
    tableSectionRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  const filteredEmails = useMemo(() => {
    let list = [...recentEmails].sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0));
    if (countryFilter) {
      list = list.filter((e) => e.origin_country === countryFilter);
    }
    if (verdictFilter === "high-risk") {
      return list.filter((e) => e.risk_score >= 50);
    }
    if (verdictFilter === "high-risk-only") {
      return list.filter((e) => e.risk_score >= 75);
    }
    if (verdictFilter === "likely-phishing") {
      return list.filter((e) => e.risk_score >= 50 && e.risk_score < 75);
    }
    if (verdictFilter === "suspicious") {
      return list.filter((e) => e.risk_score >= 25 && e.risk_score < 50);
    }
    if (verdictFilter === "legitimate") {
      return list.filter((e) => e.risk_score < 25);
    }
    return list;
  }, [recentEmails, verdictFilter, countryFilter]);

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

  const scanPct =
    activeJob && activeJob.total > 0
      ? Math.round((activeJob.processed / activeJob.total) * 100)
      : 0;

  return (
    <div className="page dashboard-page">
      <div className="page-header-row">
        <div>
          <h2>Dashboard</h2>
          {session.connected && session.email && (
            <div className="session-pill">
              <span className="session-dot" />
              <span>Mailbox: <strong>{session.email}</strong></span>
              {session.imap_host && <span className="muted-text">({session.imap_host})</span>}
            </div>
          )}
        </div>

        <div style={{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
          {session.connected ? (
            <>
              <button className="btn" onClick={() => setLoginModalOpen(true)}>
                Re-sync Top 50
              </button>
              <button className="btn btn-secondary" onClick={handleLogout}>
                Logout
              </button>
            </>
          ) : (
            <button className="btn" onClick={() => setLoginModalOpen(true)}>
              Login via Email
            </button>
          )}
          <button className="btn btn-secondary" onClick={() => navigate("/analyze")}>
            Upload .eml
          </button>
          <button className="btn btn-secondary" onClick={() => navigate("/graph")}>
            Graph Explorer
          </button>
        </div>
      </div>

      {/* Live Mailbox Scan Progress Banner */}
      {activeJob && (
        <div className={`scan-banner ${activeJob.status}`}>
          <div className="scan-banner-header">
            <div>
              <strong>
                {activeJob.status === "running"
                  ? `Scanning ${activeJob.email} (${activeJob.processed} / ${activeJob.total})...`
                  : activeJob.status === "completed"
                    ? `Scan complete: ${activeJob.succeeded} of ${activeJob.total} emails analyzed`
                    : "Mailbox scan failed"}
              </strong>
              {activeJob.current_subject && activeJob.status === "running" && (
                <div className="muted-text" style={{ marginTop: "2px" }}>
                  Analyzing: {activeJob.current_subject}
                </div>
              )}
            </div>
            {activeJob.status !== "running" && (
              <button
                type="button"
                className="inline-link-btn"
                onClick={() => setActiveJob(null)}
              >
                Dismiss
              </button>
            )}
          </div>
          <div className="scan-progress-track">
            <div className="scan-progress-fill" style={{ width: `${scanPct}%` }} />
          </div>
          {activeJob.errors.length > 0 && (
            <div className="muted-text" style={{ marginTop: "6px" }}>
              {activeJob.failed} error(s): {activeJob.errors[0]}
            </div>
          )}
        </div>
      )}

      {/* Stats Cards */}
      <div className="stats-grid">
        <div className="stat-card">
          <h3>Total Analyzed</h3>
          <div className="stat-value">{totalEmails}</div>
        </div>
        <div className="stat-card">
          <h3>High Risk / Phishing</h3>
          <div className="stat-value high-risk">{highRisk + likelyPhishing}</div>
        </div>
        <div className="stat-card">
          <h3>Suspicious</h3>
          <div className="stat-value suspicious">{suspicious}</div>
        </div>
        <div className="stat-card">
          <h3>Legitimate</h3>
          <div className="stat-value legit">{legit}</div>
        </div>
      </div>

      {/* Charts Grid */}
      <div className="dashboard-charts-grid">
        <div className="details-section">
          <h3>Verdict Distribution</h3>
          {verdictData.length > 0 ? (
            <ResponsiveContainer width="100%" height={240}>
              <PieChart>
                <Pie
                  data={verdictData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={45}
                  outerRadius={78}
                  labelLine={false}
                  label={({ name, value }) => `${name}: ${value}`}
                  onClick={(entry: any) => {
                    if (entry?.key) {
                      setVerdictFilter(entry.key);
                      scrollToTable();
                    }
                  }}
                >
                  {verdictData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.fill} style={{ cursor: "pointer" }} />
                  ))}
                </Pie>
                <Tooltip />
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <div className="chart-placeholder">No verdict data yet</div>
          )}
        </div>

        <div className="details-section">
          <h3>Top Origin Countries</h3>
          {countryData.length > 0 ? (
            <ResponsiveContainer width="100%" height={240}>
              <BarChart data={countryData} layout="vertical">
                <XAxis type="number" allowDecimals={false} />
                <YAxis type="category" dataKey="country" width={110} />
                <Tooltip />
                <Bar
                  dataKey="count"
                  fill="#3b82f6"
                  radius={[0, 4, 4, 0]}
                  style={{ cursor: "pointer" }}
                  onClick={(entry: any) => {
                    if (entry?.country) {
                      setCountryFilter((prev) => (prev === entry.country ? null : entry.country));
                      scrollToTable();
                    }
                  }}
                />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <div className="chart-placeholder">No origin country data yet</div>
          )}
        </div>
      </div>

      <div className="details-section">
        <h3>Emails Analyzed Timeline</h3>
        {timelineData.length > 0 ? (
          <ResponsiveContainer width="100%" height={200}>
            <LineChart data={timelineData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
              <XAxis dataKey="date" />
              <YAxis allowDecimals={false} />
              <Tooltip />
              <Line type="monotone" dataKey="count" stroke="#3b82f6" strokeWidth={2} />
            </LineChart>
          </ResponsiveContainer>
        ) : (
          <div className="chart-placeholder">No timeline data yet</div>
        )}
      </div>

      {/* Analyzed Emails Table */}
      <div className="details-section" ref={tableSectionRef}>
        <div className="section-header-row">
          <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
            <h3>Scanned Emails ({filteredEmails.length})</h3>
            {countryFilter && (
              <button
                type="button"
                className="pill-btn active"
                onClick={() => setCountryFilter(null)}
              >
                Country: {countryFilter} &times;
              </button>
            )}
          </div>
          <div className="filter-pills">
            <button
              className={`pill-btn ${verdictFilter === "all" ? "active" : ""}`}
              onClick={() => {
                setVerdictFilter("all");
                setCountryFilter(null);
              }}
            >
              All ({recentEmails.length})
            </button>
            <button
              className={`pill-btn ${verdictFilter === "high-risk" || verdictFilter === "high-risk-only" || verdictFilter === "likely-phishing" ? "active" : ""}`}
              onClick={() => setVerdictFilter("high-risk")}
            >
              High Risk / Phishing
            </button>
            <button
              className={`pill-btn ${verdictFilter === "suspicious" ? "active" : ""}`}
              onClick={() => setVerdictFilter("suspicious")}
            >
              Suspicious
            </button>
            <button
              className={`pill-btn ${verdictFilter === "legitimate" ? "active" : ""}`}
              onClick={() => setVerdictFilter("legitimate")}
            >
              Legitimate
            </button>
          </div>
        </div>

        {filteredEmails.length > 0 ? (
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
              {filteredEmails.map((email) => (
                <tr
                  key={email.sha256 || email.id}
                  onClick={() => navigate(`/email/${email.sha256 || email.id}`)}
                >
                  <td>{email.subject || "(No Subject)"}</td>
                  <td>{email.from_display || email.from_addr || "Unknown"}</td>
                  <td>
                    <ScoreGauge score={email.risk_score || 0} size={52} />
                  </td>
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
          <p className="muted-text">No analyzed emails match this filter.</p>
        )}
      </div>

      <MailboxLoginModal
        isOpen={loginModalOpen}
        initialEmail={session.email || ""}
        onClose={() => setLoginModalOpen(false)}
        onScanStarted={handleScanStarted}
      />
    </div>
  );
}
