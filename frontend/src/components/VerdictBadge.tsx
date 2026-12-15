interface VerdictBadgeProps {
  verdict: string;
  score: number;
  confidence: number;
}

function getVerdictColor(verdict: string): string {
  const lower = verdict.toLowerCase();
  if (lower.startsWith("legitimate")) return "#22c55e";
  if (lower.startsWith("suspicious")) return "#f59e0b";
  if (lower.startsWith("likely phishing") || lower.startsWith("likely_phishing")) return "#f97316";
  if (lower.startsWith("high-risk") || lower.startsWith("high_risk")) return "#ef4444";
  return "#64748b";
}

export function VerdictBadge({ verdict, score, confidence }: VerdictBadgeProps) {
  const color = getVerdictColor(verdict || "unknown");
  const label = (verdict || "unknown").replace(/_/g, " ").toUpperCase();

  return (
    <div className="verdict-badge" style={{ borderColor: color }}>
      <div className="verdict-header">
        <span className="verdict-label">{label}</span>
        <span className="verdict-color" style={{ backgroundColor: color }} />
      </div>
      <div className="verdict-details">
        <span className="verdict-score">Risk Score: {Math.round(score)} / 100</span>
        <span className="verdict-confidence">Confidence: {Math.round(confidence * 100)}%</span>
      </div>
    </div>
  );
}
