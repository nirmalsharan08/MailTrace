import { useEffect, useState } from "react";
import {
  verifyAudit,
  getAuditLog,
  type AuditVerifyResponse,
  type AuditEntry,
} from "../api/client";

interface AuditLogEntry {
  id: string;
  ts: string;
  actor: string;
  action: string;
  email_id?: string | null;
  prev_hash: string;
  entry_hash: string;
}

export function AuditPage() {
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResponse | null>(null);
  const [auditLog, setAuditLog] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    // Fetch audit log
    getAuditLog()
      .then((entries) => {
        setAuditLog(entries);
        setError(null);
      })
      .catch((e) => {
        console.error("Failed to load audit log:", e);
        setError("Failed to load audit log entries");
      })
      .finally(() => setLoading(false));
  }, []);

  const handleVerify = async () => {
    setVerifying(true);
    setVerifyResult(null);
    setError(null);

    try {
      const result = await verifyAudit();
      setVerifyResult(result);
    } catch (e) {
      console.error("Verification failed:", e);
      setError("Verification request failed");
    } finally {
      setVerifying(false);
    }
  };

  const formatHash = (hash: string) => {
    return `${hash.slice(0, 8)}...${hash.slice(-8)}`;
  };

  const formatTime = (ts: string) => {
    try {
      return new Date(ts).toLocaleString();
    } catch {
      return ts;
    }
  };

  if (loading) {
    return (
      <div className="page audit-page">
        <h2>Audit Log</h2>
        <div className="loading">Loading audit entries...</div>
      </div>
    );
  }

  return (
    <div className="page audit-page">
      <h2>Audit Log</h2>

      {/* Verify Integrity Section */}
      <div className="audit-controls">
        <button onClick={handleVerify} disabled={verifying}>
          {verifying ? "Verifying..." : "Verify Integrity"}
        </button>

        {verifyResult && (
          <div className={`verify-result ${verifyResult.valid ? "valid" : "invalid"}`}>
            {verifyResult.valid ? (
              <>
                <span style={{ marginRight: "8px" }}>✓ Chain is valid</span>
                <span style={{ opacity: 0.8 }}>Entries verified: {verifyResult.entries_checked}</span>
              </>
            ) : (
              <>
                <span style={{ marginRight: "8px" }}>✗ Chain has been tampered with</span>
                {verifyResult.error && <span>Error: {verifyResult.error}</span>}
              </>
            )}
          </div>
        )}
      </div>

      {/* Error Message */}
      {error && <div className="error-alert">{error}</div>}

      {/* Audit Log Table */}
      <div className="audit-log">
        <h3>Entries ({auditLog.length})</h3>

        {auditLog.length === 0 ? (
          <div className="loading">
            <p>No audit entries.</p>
          </div>
        ) : (
          <table className="audit-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Email</th>
                <th>Prev Hash</th>
                <th>Entry Hash</th>
              </tr>
            </thead>
            <tbody>
              {auditLog.map((entry) => (
                <tr key={entry.id}>
                  <td>{formatTime(entry.ts)}</td>
                  <td>{entry.actor}</td>
                  <td>{entry.action}</td>
                  <td>
                    {entry.email_id ? (
                      <code style={{ fontSize: "11px" }}>
                        {entry.email_id.slice(0, 8)}...{entry.email_id.slice(-8)}
                      </code>
                    ) : (
                      "-"
                    )}
                  </td>
                  <td className="hash-cell">
                    {entry.prev_hash ? formatHash(entry.prev_hash) : "—"}
                  </td>
                  <td className="hash-cell">{formatHash(entry.entry_hash)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Chain Verification Info */}
      <div className="details-section" style={{ marginTop: "24px" }}>
        <h3>Chain Verification</h3>
        <p style={{ color: "var(--text-muted)", fontSize: "14px", lineHeight: "1.6" }}>
          The audit log uses a hash-chained structure where each entry's hash includes the previous entry's hash.
          This ensures that any tampering with the log is immediately detectable.
        </p>
        <ul style={{ color: "var(--text-muted)", fontSize: "14px", paddingLeft: "20px", marginTop: "8px" }}>
          <li><strong>Entry Hash:</strong> SHA-256 hash of (prev_hash + timestamp + actor + action + email_id)</li>
          <li><strong>Verification:</strong> Click "Verify Integrity" to validate the entire chain</li>
          <li><strong>Privacy:</strong> Hashes protect email content while enabling integrity verification</li>
        </ul>
      </div>
    </div>
  );
}