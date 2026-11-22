interface VerdictBadgeProps {
  verdict: string;
  score: number;
  confidence: number;
}

const VERDICT_COLORS: Record<string, string> = {
  legitimate: "#22c55e",
  suspicious: "#f59e0b",
  likely_phishing: "#ef4444",
  high_risk: "#dc2626",
  spoofed: "#64748b",
  impersonation: "#8b5cf6",
  phishing: "#ef4444",
  bec: "#f97316",
  malware_delivery: "#dc2626",
  compromised_account: "#059669",
};

export function VerdictBadge({ verdict, score, confidence }: VerdictBadgeProps) {
  const color = VERDICT_COLORS[verdict] || "#64748b";
  const label = verdict.replace(/_/g, " ").replace(/\b\w/g, (l) => l.toUpperCase());

  return (
    <div className="verdict-badge" style={{ borderColor: color }}>
      <div className="verdict-header">
        <span className="verdict-label">{label}</span>
        <span className="verdict-color" style={{ backgroundColor: color }} />
      </div>
      <div className="verdict-details">
        <span className="verdict-score">Score: {Math.round(score)}%</span>
        <span className="verdict-confidence">Confidence: {Math.round(confidence * 100)}%</span>
      </div>
    </div>
  );
}