import { useEffect, useState } from "react";
import { getAuditLog, verifyAudit, type AuditEntry, type AuditVerifyResponse } from "../api/client";

export function AuditPage() {
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResponse | null>(null);
  const [auditLog, setAuditLog] = useState<AuditEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getAuditLog()
      .then((entries) => {
        setAuditLog(entries);
        setError(null);
      })
      .catch((e) => {
        console.error("Failed to load audit log:", e);
        setError("Failed to load audit log entries.");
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
      setError("Verification request failed.");
    } finally {
      setVerifying(false);
    }
  };

  const formatHash = (hash: string) => {
    if (!hash || hash.length < 16) return hash || "—";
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

  const checkedCount = verifyResult?.entries_checked ?? verifyResult?.total_entries ?? 0;

  return (
    <div className="page audit-page">
      <h2>Audit Log</h2>

      <div className="audit-controls">
        <button onClick={handleVerify} disabled={verifying}>
          {verifying ? "Verifying..." : "Verify Integrity"}
        </button>

        {verifyResult && (
          <div className={`verify-result ${verifyResult.valid ? "valid" : "invalid"}`}>
            {verifyResult.valid ? (
              <>
                <span style={{ marginRight: "8px" }}>Chain verified</span>
                <span style={{ opacity: 0.85 }}>({checkedCount} entries checked)</span>
              </>
            ) : (
              <>
                <span style={{ marginRight: "8px" }}>Tampering detected:</span>
                <span>{verifyResult.error || verifyResult.message}</span>
              </>
            )}
          </div>
        )}
      </div>

      {error && <div className="error-alert">{error}</div>}

      <div className="audit-log">
        <h3>Entries ({auditLog.length})</h3>

        {auditLog.length === 0 ? (
          <div className="loading">
            <p>No audit entries recorded yet.</p>
          </div>
        ) : (
          <table className="audit-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Email / Target</th>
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
                        {entry.email_id.length > 16
                          ? `${entry.email_id.slice(0, 8)}...${entry.email_id.slice(-8)}`
                          : entry.email_id}
                      </code>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td className="hash-cell">{formatHash(entry.prev_hash)}</td>
                  <td className="hash-cell">{formatHash(entry.entry_hash)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="details-section" style={{ marginTop: "24px" }}>
        <h3>Chain Verification</h3>
        <p className="muted-text" style={{ lineHeight: "1.6" }}>
          Each audit record stores a SHA-256 hash computed over the previous entry&apos;s hash,
          timestamp, actor, action, and target email ID. Modifying or deleting any row breaks
          subsequent hashes.
        </p>
      </div>
    </div>
  );
}
