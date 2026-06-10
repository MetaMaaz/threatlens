import { riskColor, typeColor } from "../api";

export function RiskBadge({ level }: { level?: string }) {
  return (
    <span className="px-2 py-0.5 rounded text-xs font-medium"
      style={{ background: `${riskColor(level)}22`, color: riskColor(level) }}>
      {level}
    </span>
  );
}

export function TypeBadge({ type }: { type: string }) {
  return (
    <span className="px-2 py-0.5 rounded text-xs font-mono"
      style={{ background: `${typeColor(type)}22`, color: typeColor(type) }}>
      {type}
    </span>
  );
}
