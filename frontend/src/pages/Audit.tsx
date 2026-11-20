import { useEffect, useState } from "react";
import {
  verifyAudit,
  getAuditLog,
  type AuditVerifyResponse,
  type AuditEntry,
} from "../api/client";

export function AuditPage() {
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResponse | null>(null);
  const [auditLog, setAuditLog] = useState<AuditEntry[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    // Fetch audit log
    getAuditLog().then(setAuditLog).catch(console.error).finally(() => setLoading(false));
  }, []);

  const handleVerify = async () => {
    setVerifying(true);
    try {
      const result = await verifyAudit();
      setVerifyResult(result);
    } catch (e) {
      console.error("Verification failed:", e);
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="page audit-page">
      <h2>Audit Log</h2>

      <div className="audit-controls">
        <button onClick={handleVerify} disabled={verifying}>
          {verifying ? "Verifying..." : "Verify Integrity"}
        </button>
        {verifyResult && (
          <div className={`verify-result ${verifyResult.valid ? "valid" : "invalid"}`}>
            {verifyResult.valid ? "✓ Chain is valid" : "✗ Chain has been tampered with"}
          </div>
        )}
      </div>

      <div className="audit-log">
        <h3>Entries ({auditLog.length})</h3>
        {loading ? (
          <div className="loading">Loading audit log...</div>
        ) : auditLog.length === 0 ? (
          <p>No audit entries.</p>
        ) : (
          <table className="audit-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Email</th>
                <th>Hash</th>
              </tr>
            </thead>
            <tbody>
              {auditLog.map((entry) => (
                <tr key={entry.id}>
                  <td>{new Date(entry.ts).toLocaleString()}</td>
                  <td>{entry.actor}</td>
                  <td>{entry.action}</td>
                  <td>{entry.email_id || "-"}</td>
                  <td className="hash-cell">{entry.entry_hash.slice(0, 16)}...</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}