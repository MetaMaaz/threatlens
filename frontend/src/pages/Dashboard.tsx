import { useEffect, useState } from "react";
import { Doughnut, Bar, Line } from "react-chartjs-2";
import {
  Chart, ArcElement, BarElement, CategoryScale, LinearScale,
  PointElement, LineElement, Tooltip, Legend,
} from "chart.js";
import api, { typeColor } from "../api";

Chart.register(ArcElement, BarElement, CategoryScale, LinearScale,
  PointElement, LineElement, Tooltip, Legend);

const palette = ["#58a6ff", "#bc8cff", "#ff9bce", "#ffa657", "#56d364", "#f0883e", "#f85149", "#79c0ff"];

function Stat({ label, value, accent }: { label: string; value: number | string; accent?: string }) {
  return (
    <div className="bg-panel border border-edge rounded-xl p-4">
      <div className="text-2xl font-bold" style={{ color: accent }}>{value}</div>
      <div className="text-xs text-slate-400 mt-1">{label}</div>
    </div>
  );
}

export default function Dashboard() {
  const [s, setS] = useState<any>(null);
  useEffect(() => { api.get("/dashboard/stats").then((r) => setS(r.data)); }, []);
  if (!s) return <div className="text-slate-400">Loading…</div>;

  const chartOpts: any = { plugins: { legend: { labels: { color: "#cbd5e1", boxWidth: 12 } } },
    scales: { x: { ticks: { color: "#94a3b8" } }, y: { ticks: { color: "#94a3b8" } } } };

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold">Dashboard</h1>
      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
        <Stat label="Total IOCs" value={s.total_iocs} accent="#58a6ff" />
        <Stat label="High-Risk IOCs" value={s.high_risk_iocs} accent="#f0883e" />
        <Stat label="Critical Alerts" value={s.critical_alerts} accent="#f85149" />
        <Stat label="New Today" value={s.new_iocs_today} accent="#56d364" />
        <Stat label="Active Feeds" value={s.active_feeds} accent="#bc8cff" />
      </div>

      <div className="grid md:grid-cols-2 gap-6">
        <div className="bg-panel border border-edge rounded-xl p-5">
          <h2 className="text-sm font-semibold mb-3">IOC Type Distribution</h2>
          <Doughnut data={{
            labels: Object.keys(s.ioc_type_distribution),
            datasets: [{ data: Object.values(s.ioc_type_distribution),
              backgroundColor: Object.keys(s.ioc_type_distribution).map(typeColor) }],
          }} options={chartOpts} />
        </div>
        <div className="bg-panel border border-edge rounded-xl p-5">
          <h2 className="text-sm font-semibold mb-3">Severity Breakdown</h2>
          <Doughnut data={{
            labels: Object.keys(s.severity_breakdown),
            datasets: [{ data: Object.values(s.severity_breakdown),
              backgroundColor: ["#3fb950", "#d29922", "#f0883e", "#f85149"] }],
          }} options={chartOpts} />
        </div>
        <div className="bg-panel border border-edge rounded-xl p-5">
          <h2 className="text-sm font-semibold mb-3">Top Malicious Countries</h2>
          <Bar data={{
            labels: Object.keys(s.top_countries),
            datasets: [{ label: "IOCs", data: Object.values(s.top_countries), backgroundColor: "#58a6ff" }],
          }} options={chartOpts} />
        </div>
        <div className="bg-panel border border-edge rounded-xl p-5">
          <h2 className="text-sm font-semibold mb-3">Threat Trend (14 days)</h2>
          <Line data={{
            labels: s.threat_trend.map((t: any) => t.date.slice(5)),
            datasets: [{ label: "New IOCs", data: s.threat_trend.map((t: any) => t.count),
              borderColor: "#f0883e", backgroundColor: "rgba(240,136,62,0.2)", fill: true, tension: 0.3 }],
          }} options={chartOpts} />
        </div>
      </div>
    </div>
  );
}
