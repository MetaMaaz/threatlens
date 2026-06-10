import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import api from "../api";
import { RiskBadge } from "../components/Badge";

export default function Alerts() {
  const [rows, setRows] = useState<any[]>([]);
  const load = () => api.get("/alerts").then((r) => setRows(r.data));
  useEffect(() => { load(); }, []);
  const ack = async (id: number) => { await api.post(`/alerts/${id}/acknowledge`); load(); };

  return (
    <div className="space-y-5">
      <h1 className="text-2xl font-bold">Alerts</h1>
      <div className="bg-panel border border-edge rounded-xl overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-ink text-slate-400 text-left">
            <tr><th className="px-4 py-2">Rule</th><th className="px-4 py-2">Severity</th>
              <th className="px-4 py-2">Description</th><th className="px-4 py-2">IOC</th>
              <th className="px-4 py-2"></th></tr>
          </thead>
          <tbody>
            {rows.map((a) => (
              <tr key={a.id} className={`border-t border-edge ${a.acknowledged ? "opacity-50" : ""}`}>
                <td className="px-4 py-2 font-medium">{a.rule}</td>
                <td className="px-4 py-2"><RiskBadge level={a.severity[0].toUpperCase() + a.severity.slice(1)} /></td>
                <td className="px-4 py-2 text-slate-300">{a.description}</td>
                <td className="px-4 py-2"><Link to={`/iocs/${a.ioc_id}`} className="text-blue-300 hover:underline">#{a.ioc_id}</Link></td>
                <td className="px-4 py-2">
                  {!a.acknowledged &&
                    <button onClick={() => ack(a.id)} className="text-xs text-blue-300 hover:underline">Acknowledge</button>}
                </td>
              </tr>
            ))}
            {rows.length === 0 && <tr><td colSpan={5} className="px-4 py-6 text-center text-slate-500">No alerts</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
