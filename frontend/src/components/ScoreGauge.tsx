interface ScoreGaugeProps {
  score: number;
  size?: number;
}

export function ScoreGauge({ score, size = 120 }: ScoreGaugeProps) {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(score) ? score : 0));
  const strokeWidth = size <= 70 ? 8 : 14;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  const getColor = (s: number) => {
    if (s < 25) return "#22c55e";
    if (s < 50) return "#f59e0b";
    if (s < 75) return "#f97316";
    return "#ef4444";
  };

  const color = getColor(clamped);
  const center = size / 2;

  return (
    <div className="score-gauge" style={{ "--size": `${size}px` } as React.CSSProperties}>
      <svg className="gauge-svg" viewBox={`0 0 ${size} ${size}`} width={size} height={size}>
        <circle
          className="gauge-bg"
          cx={center}
          cy={center}
          r={radius}
          fill="none"
          strokeWidth={strokeWidth}
        />
        <circle
          className="gauge-progress"
          cx={center}
          cy={center}
          r={radius}
          fill="none"
          strokeWidth={strokeWidth}
          stroke={color}
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          strokeLinecap="round"
        />
      </svg>
      <div className="gauge-center">
        <span className="gauge-value" style={{ fontSize: size <= 70 ? "13px" : "20px" }}>
          {Math.round(clamped)}%
        </span>
      </div>
    </div>
  );
}
