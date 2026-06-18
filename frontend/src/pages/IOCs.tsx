import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import api, { defang } from "../api";
import { RiskBadge, TypeBadge } from "../components/Badge";

export default function IOCs() {
  const [rows, setRows] = useState<any[]>([]);
  const [q, setQ] = useState("");
  const [val, setVal] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");

  const load = async () => {
    const url = q ? `/search?q=${encodeURIComponent(q)}` : "/iocs?limit=200";
    const { data } = await api.get(url);
    setRows(data);
  };
  useEffect(() => { load(); }, []);

  const add = async () => {
    if (!val.trim()) return;
    setBusy(true); setMsg("");
    try {
      const { data } = await api.post("/iocs", { value: val.trim() });
      setMsg(`Added ${defang(data.value)} — score ${data.threat_score} (${data.risk_level})`);
      setVal(""); load();
    } catch (e: any) {
      setMsg(e.response?.data?.detail || "Failed to add IOC");
    } finally { setBusy(false); }
  };

  const importFile = async (e: React.ChangeEvent<HTMLInputElement>, kind: "csv" | "json") => {
    const f = e.target.files?.[0]; if (!f) return;
    const fd = new FormData(); fd.append("file", f);
    const { data } = await api.post(`/iocs/import/${kind}`, fd);
    setMsg(`Imported ${data.added}, skipped ${data.skipped}`); load();
  };

  return (
    <div className="space-y-5">
      <h1 className="text-2xl font-bold">Indicators of Compromise</h1>

      <div className="bg-panel border border-edge rounded-xl p-4 flex flex-wrap gap-3 items-center">
        <input className="flex-1 min-w-[240px] bg-ink border border-edge rounded px-3 py-2 text-sm font-mono"
          placeholder="Add IOC (IP, domain, URL, email, hash) — type auto-detected"
          value={val} onChange={(e) => setVal(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && add()} />
        <button onClick={add} disabled={busy}
          className="bg-blue-600 hover:bg-blue-500 rounded px-4 py-2 text-sm">Add & Enrich</button>
        <label className="text-sm text-slate-300 cursor-pointer hover:text-white">
          Import CSV<input type="file" accept=".csv" hidden onChange={(e) => importFile(e, "csv")} />
        </label>
        <label className="text-sm text-slate-300 cursor-pointer hover:text-white">
          Import JSON<input type="file" accept=".json" hidden onChange={(e) => importFile(e, "json")} />
        </label>
        <a href="/api/reports/iocs.csv" className="text-sm text-slate-300 hover:text-white">Export CSV</a>
      </div>
      {msg && <div className="text-sm text-blue-300">{msg}</div>}

      <div className="flex gap-2">
        <input className="flex-1 bg-ink border border-edge rounded px-3 py-2 text-sm"
          placeholder="Search by value, type, country, malware…" value={q}
          onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => e.key === "Enter" && load()} />
        <button onClick={load} className="bg-edge hover:bg-slate-700 rounded px-4 py-2 text-sm">Search</button>
      </div>

      <div className="bg-panel border border-edge rounded-xl overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-ink text-slate-400 text-left">
            <tr>
              <th className="px-4 py-2">Indicator</th><th className="px-4 py-2">Type</th>
              <th className="px-4 py-2">Score</th><th className="px-4 py-2">Risk</th>
              <th className="px-4 py-2">Malware</th><th className="px-4 py-2">Country</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id} className="border-t border-edge hover:bg-edge/40">
                <td className="px-4 py-2 font-mono">
                  <Link to={`/iocs/${r.id}`} className="text-blue-300 hover:underline">{defang(r.value)}</Link>
                </td>
                <td className="px-4 py-2"><TypeBadge type={r.type} /></td>
                <td className="px-4 py-2 font-semibold">{r.threat_score}</td>
                <td className="px-4 py-2"><RiskBadge level={r.risk_level} /></td>
                <td className="px-4 py-2 text-slate-300">{r.malware_family || "—"}</td>
                <td className="px-4 py-2 text-slate-300">{r.country || "—"}</td>
              </tr>
            ))}
            {rows.length === 0 && (
              <tr><td colSpan={6} className="px-4 py-6 text-center text-slate-500">No indicators</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
