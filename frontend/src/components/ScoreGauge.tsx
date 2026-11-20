interface ScoreGaugeProps {
  score: number;
  size?: number;
}

export function ScoreGauge({ score, size = 120 }: ScoreGaugeProps) {
  const radius = (size - 16) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;

  const getColor = (s: number) => {
    if (s < 25) return "#22c55e";
    if (s < 50) return "#f59e0b";
    if (s < 75) return "#ef4444";
    return "#dc2626";
  };

  const color = getColor(score);

  return (
    <div className="score-gauge" style={{ "--size": `${size}px` } as any}>
      <svg className="gauge-svg" viewBox="0 0 120 120">
        <circle
          className="gauge-bg"
          cx={60}
          cy={60}
          r={radius}
          fill="none"
          strokeWidth={16}
        />
        <circle
          className="gauge-progress"
          cx={60}
          cy={60}
          r={radius}
          fill="none"
          strokeWidth={16}
          stroke={color}
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          strokeLinecap="round"
          style={{ transform: "rotate(-90deg)", transformOrigin: "center" }}
        />
      </svg>
      <div className="gauge-center">
        <span className="gauge-value">{score}%</span>
      </div>
    </div>
  );
}