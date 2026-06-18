import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import api, { defang, riskColor, typeColor } from "../api";

// Lightweight self-contained force-directed graph (no heavy deps).
export default function Graph() {
  const [data, setData] = useState<{ nodes: any[]; edges: any[] }>({ nodes: [], edges: [] });
  const [filter, setFilter] = useState("all");
  const ref = useRef<SVGSVGElement>(null);
  const nav = useNavigate();

  useEffect(() => { api.get("/graph").then((r) => setData(r.data)); }, []);

  const W = 900, H = 600;
  const nodes = data.nodes.filter((n) => filter === "all" || n.type === filter);
  const ids = new Set(nodes.map((n) => n.id));
  const edges = data.edges.filter((e) => ids.has(e.source) && ids.has(e.target));

  // Deterministic circular-ish layout with simple separation.
  const pos: Record<number, { x: number; y: number }> = {};
  nodes.forEach((n, i) => {
    const angle = (i / Math.max(nodes.length, 1)) * Math.PI * 2;
    const r = 200 + (n.id % 7) * 18;
    pos[n.id] = { x: W / 2 + Math.cos(angle) * r, y: H / 2 + Math.sin(angle) * r };
  });

  const types = ["all", ...Array.from(new Set(data.nodes.map((n) => n.type)))];

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-3">
        <h1 className="text-2xl font-bold">Threat Graph</h1>
        <select value={filter} onChange={(e) => setFilter(e.target.value)}
          className="bg-ink border border-edge rounded px-2 py-1 text-sm">
          {types.map((t) => <option key={t} value={t}>{t}</option>)}
        </select>
        <span className="text-xs text-slate-500">{nodes.length} nodes · {edges.length} edges · click a node to investigate</span>
      </div>
      <div className="bg-panel border border-edge rounded-xl overflow-hidden">
        <svg ref={ref} viewBox={`0 0 ${W} ${H}`} className="w-full" style={{ height: 600 }}>
          {edges.map((e, i) => {
            const a = pos[e.source], b = pos[e.target];
            if (!a || !b) return null;
            return (
              <g key={i}>
                <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="#2c3a59" strokeWidth={1.5} />
                <text x={(a.x + b.x) / 2} y={(a.y + b.y) / 2} fill="#64748b" fontSize={9}>
                  {e.type}
                </text>
              </g>
            );
          })}
          {nodes.map((n) => {
            const p = pos[n.id];
            const rad = 10 + (n.threat_score / 100) * 14;
            return (
              <g key={n.id} transform={`translate(${p.x},${p.y})`} style={{ cursor: "pointer" }}
                onClick={() => nav(`/iocs/${n.id}`)}>
                <circle r={rad} fill={typeColor(n.type)} stroke={riskColor(
                  n.threat_score > 75 ? "Critical" : n.threat_score > 50 ? "High" :
                  n.threat_score > 25 ? "Medium" : "Low")} strokeWidth={2.5} />
                <text y={rad + 12} textAnchor="middle" fill="#cbd5e1" fontSize={9}>
                  {(() => { const d = defang(n.label); return d.length > 22 ? d.slice(0, 22) + "…" : d; })()}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}
