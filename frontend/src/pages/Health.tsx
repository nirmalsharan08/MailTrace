import {useEffect, useState} from "react";
import {getHealth} from "../api/client";

export function HealthPage() {
  const [status, setStatus] = useState<string>("checking...");
  const [offline, setOffline] = useState<boolean | null>(null);

  useEffect(() => {
    getHealth().then((d) => {
      setStatus(d.status);
      setOffline(d.offline_mode ?? null);
    }).catch(() => setStatus("unreachable"));
  }, []);

  return (
    <div className="app-shell">
      <header className="app-header">
        <h1>MailTrace</h1>
        <span className="badge">{status}</span>
      </header>
      <main className="app-main">
        <p>Frontend is running.</p>
        <p>Backend health: <strong>{status}</strong>{offline !== null ? ` (offline mode: ${offline})` : ""}</p>
        <p className="muted">Phase 0 skeleton. Next: Dashboard, Analyze, Email detail.</p>
      </main>
      <footer className="app-footer">
        <i>Geolocation and attribution are probabilistic indicators, not proof of identity.</i>
      </footer>
    </div>
  );
}