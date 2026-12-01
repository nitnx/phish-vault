import type { Severity } from '../engine/scanner';

export const SEVERITY_COLOR: Record<Severity, string> = {
  Safe: '#22c55e',
  Caution: '#eab308',
  'High Risk': '#f97316',
  Critical: '#ef4444',
};

/** Semi-circular SVG gauge, 0..100. */
export default function Gauge({ score, severity }: { score: number; severity: Severity }) {
  const r = 80, cx = 100, cy = 100;
  const arc = Math.PI * r;
  const color = SEVERITY_COLOR[severity];
  const angle = Math.PI * (1 - score / 100);
  const nx = cx + (r - 14) * Math.cos(angle);
  const ny = cy - (r - 14) * Math.sin(angle);
  const path = `M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`;
  return (
    <svg viewBox="0 0 200 125" role="img" aria-label={`Risk score ${score} out of 100, ${severity}`} className="gauge">
      <path d={path} fill="none" stroke="#1f2937" strokeWidth="16" strokeLinecap="round" />
      <path
        d={path} fill="none" stroke={color} strokeWidth="16" strokeLinecap="round"
        strokeDasharray={`${(arc * score) / 100} ${arc}`} style={{ transition: 'stroke-dasharray .6s ease' }}
      />
      <line x1={cx} y1={cy} x2={nx} y2={ny} stroke="#e5e7eb" strokeWidth="3" strokeLinecap="round" />
      <circle cx={cx} cy={cy} r="6" fill="#e5e7eb" />
      <text x={cx} y={cy - 28} textAnchor="middle" fontSize="30" fontWeight="700" fill={color}>{score}</text>
      <text x={cx} y={cy + 20} textAnchor="middle" fontSize="12" fill="#9ca3af">{severity.toUpperCase()}</text>
    </svg>
  );
}
