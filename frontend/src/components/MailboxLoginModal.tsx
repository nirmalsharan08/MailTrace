import { useEffect, useState } from "react";
import {
  getGoogleAuthUrl,
  getImapPreset,
  getMailboxProviders,
  loginAndScanMailbox,
  type MailboxScanJob,
} from "../api/client";

interface MailboxLoginModalProps {
  isOpen: boolean;
  initialEmail?: string;
  onClose: () => void;
  onScanStarted: (job: MailboxScanJob) => void;
}

export function MailboxLoginModal({
  isOpen,
  initialEmail = "",
  onClose,
  onScanStarted,
}: MailboxLoginModalProps) {
  const [email, setEmail] = useState(initialEmail);
  const [password, setPassword] = useState("");
  const [imapHost, setImapHost] = useState("");
  const [imapPort, setImapPort] = useState(993);
  const [providerHint, setProviderHint] = useState("");
  const [folder, setFolder] = useState("INBOX");
  const [limit, setLimit] = useState(50);
  const [replaceExisting, setReplaceExisting] = useState(true);
  const [liveChecks, setLiveChecks] = useState(true);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [showAppPasswordGuide, setShowAppPasswordGuide] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [googleConfigured, setGoogleConfigured] = useState<boolean>(false);
  const [googleRedirectUri, setGoogleRedirectUri] = useState<string>(
    "http://localhost:8000/api/mailbox/google/callback"
  );
  const [showGoogleSetup, setShowGoogleSetup] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    if (initialEmail) setEmail(initialEmail);
    getMailboxProviders()
      .then((p) => {
        setGoogleConfigured(p.google_oauth);
        if (p.google_redirect_uri) setGoogleRedirectUri(p.google_redirect_uri);
      })
      .catch(() => {});
  }, [isOpen, initialEmail]);

  useEffect(() => {
    if (!email.includes("@")) {
      setProviderHint("");
      return;
    }
    const timer = setTimeout(() => {
      getImapPreset(email)
        .then((preset) => {
          setImapHost((prev) => prev || preset.imap_host);
          setImapPort(preset.imap_port || 993);
          setProviderHint(preset.provider);
        })
        .catch(() => {});
    }, 250);
    return () => clearTimeout(timer);
  }, [email]);

  if (!isOpen) return null;

  const handleEmailChange = (val: string) => {
    setEmail(val);
    setImapHost("");
  };

  const handleGoogleSignIn = async () => {
    setError(null);
    if (!googleConfigured) {
      setShowGoogleSetup((v) => !v);
      return;
    }
    setSubmitting(true);
    try {
      const { auth_url } = await getGoogleAuthUrl({
        replace_existing: replaceExisting,
        live_checks: liveChecks,
        limit,
      });
      window.location.href = auth_url;
    } catch (err: any) {
      const detail = err?.response?.data?.detail || err?.message || "Failed to start Google sign-in.";
      setError(String(detail));
      setSubmitting(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);

    try {
      const job = await loginAndScanMailbox({
        email: email.trim(),
        password,
        imap_host: imapHost.trim() || undefined,
        imap_port: imapPort,
        folder: folder.trim() || "INBOX",
        limit,
        replace_existing: replaceExisting,
        live_checks: liveChecks,
      });
      setPassword("");
      onScanStarted(job);
      onClose();
    } catch (err: any) {
      const detail = err?.response?.data?.detail || err?.message || "Failed to connect to mailbox.";
      setError(String(detail));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>Login via Email</h3>
          <button type="button" className="close-btn" onClick={onClose} aria-label="Close">
            &times;
          </button>
        </div>

        <p className="muted-text" style={{ marginBottom: "14px" }}>
          Connect read-only to your inbox and scan the top {limit} most recently received emails.
          Credentials are used only in memory for this session.
        </p>

        {error && <div className="error-alert">{error}</div>}

        {/* 1-Click Google OAuth2 (shown prominently when configured in .env) */}
        {googleConfigured && (
          <>
            <button
              type="button"
              className="google-oauth-btn"
              onClick={handleGoogleSignIn}
              disabled={submitting}
            >
              <span className="google-g">G</span>
              <span>Continue with Google (Scan Top {limit} Gmail)</span>
            </button>
            <div className="oauth-divider">
              <span>or sign in via IMAP</span>
            </div>
          </>
        )}

        <form onSubmit={handleSubmit} className="modal-form">
          <div className="form-field">
            <label htmlFor="mailbox-email">Email Address</label>
            <input
              id="mailbox-email"
              type="email"
              required
              placeholder="you@gmail.com"
              value={email}
              onChange={(e) => handleEmailChange(e.target.value)}
              disabled={submitting}
            />
            {providerHint && <span className="field-hint">{providerHint}</span>}
          </div>

          <div className="form-field">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px" }}>
              <label htmlFor="mailbox-password">Password / App Password</label>
              <button
                type="button"
                className="inline-link-btn"
                onClick={() => setShowAppPasswordGuide(true)}
                style={{ fontSize: "11px" }}
              >
                How to get App Password?
              </button>
            </div>
            <input
              id="mailbox-password"
              type="password"
              required
              placeholder="16-char App Password or mail password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={submitting}
            />
          </div>

          <div className="form-checkboxes">
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={replaceExisting}
                onChange={(e) => setReplaceExisting(e.target.checked)}
                disabled={submitting}
              />
              <span>Clear existing demo/previous emails before scanning</span>
            </label>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={liveChecks}
                onChange={(e) => setLiveChecks(e.target.checked)}
                disabled={submitting}
              />
              <span>Run live DNS / WHOIS / GeoIP checks</span>
            </label>
          </div>

          <div>
            <button
              type="button"
              className="inline-link-btn"
              onClick={() => setShowAdvanced((v) => !v)}
            >
              {showAdvanced ? "Hide IMAP server settings" : "Configure IMAP server / email count"}
            </button>
          </div>

          {showAdvanced && (
            <div className="advanced-grid">
              <div className="form-field">
                <label htmlFor="imap-host">IMAP Host</label>
                <input
                  id="imap-host"
                  type="text"
                  value={imapHost}
                  onChange={(e) => setImapHost(e.target.value)}
                  placeholder="imap.gmail.com"
                  disabled={submitting}
                />
              </div>
              <div className="form-field">
                <label htmlFor="imap-port">Port</label>
                <input
                  id="imap-port"
                  type="number"
                  value={imapPort}
                  onChange={(e) => setImapPort(Number(e.target.value) || 993)}
                  disabled={submitting}
                />
              </div>
              <div className="form-field">
                <label htmlFor="imap-folder">Folder</label>
                <input
                  id="imap-folder"
                  type="text"
                  value={folder}
                  onChange={(e) => setFolder(e.target.value)}
                  disabled={submitting}
                />
              </div>
              <div className="form-field">
                <label htmlFor="imap-limit">Top Emails</label>
                <input
                  id="imap-limit"
                  type="number"
                  min={1}
                  max={100}
                  value={limit}
                  onChange={(e) => setLimit(Math.max(1, Math.min(100, Number(e.target.value) || 50)))}
                  disabled={submitting}
                />
              </div>
            </div>
          )}

          <div className="modal-actions">
            <button type="button" className="btn btn-secondary" onClick={onClose} disabled={submitting}>
              Cancel
            </button>
            <button type="submit" className="btn" disabled={submitting || !email || !password}>
              {submitting ? "Connecting..." : `Login & Scan Top ${limit}`}
            </button>
          </div>
        </form>
      </div>

      {showAppPasswordGuide && (
        <div
          className="modal-backdrop"
          style={{ zIndex: 1100 }}
          onClick={() => setShowAppPasswordGuide(false)}
        >
          <div
            className="modal-card"
            style={{ maxWidth: "460px" }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h3>How to Get a Gmail App Password</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setShowAppPasswordGuide(false)}
                aria-label="Close guide"
              >
                &times;
              </button>
            </div>
            <p className="modal-subtitle">
              Google blocks your regular Gmail password for IMAP login. Use a 16-character App Password instead:
            </p>
            <ol style={{ margin: "12px 0 16px", paddingLeft: "20px", lineHeight: "1.6", fontSize: "13px", color: "#cbd5e1" }}>
              <li>Turn on <strong>2-Step Verification</strong> in your Google Account security settings.</li>
              <li>Open the <strong>Google App Passwords</strong> page using the button below.</li>
              <li>Enter an app name (e.g., <code>MailTrace</code>) and click <strong>Create</strong>.</li>
              <li>Copy the <strong>16-character password</strong> shown and paste it into the Password field.</li>
            </ol>
            <p style={{ fontSize: "12px", color: "#94a3b8", marginBottom: "16px" }}>
              Using Outlook, Yahoo, or another provider? Generate an App Password from your email provider&apos;s Security settings.
            </p>
            <div className="modal-actions" style={{ justifyContent: "space-between" }}>
              <a
                href="https://myaccount.google.com/apppasswords"
                target="_blank"
                rel="noreferrer"
                className="btn"
                style={{ textDecoration: "none" }}
              >
                Open Google App Passwords &rarr;
              </a>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setShowAppPasswordGuide(false)}
              >
                Got it
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
