import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import api, { defang, defangBlob } from "../api";
import { RiskBadge, TypeBadge } from "../components/Badge";

const STATUSES = ["new", "investigating", "confirmed_threat", "false_positive", "closed"];

export default function IOCDetail() {
  const { id } = useParams();
  const [w, setW] = useState<any>(null);
  const [notes, setNotes] = useState("");
  const [status, setStatus] = useState("new");

  const load = async () => {
    const { data } = await api.get(`/investigations/${id}`);
    setW(data);
    setNotes(data.investigation?.notes || "");
    setStatus(data.investigation?.status || "new");
  };
  useEffect(() => { load(); }, [id]);
  if (!w) return <div className="text-slate-400">Loading…</div>;

  const save = async () => {
    await api.patch(`/investigations/${id}`, { status, notes });
    load();
  };

  const ioc = w.ioc;
  return (
    <div className="space-y-5">
      <div className="flex items-center gap-3">
        <h1 className="text-xl font-bold font-mono break-all">{defang(ioc.value)}</h1>
        <TypeBadge type={ioc.type} />
        <RiskBadge level={ioc.risk_level} />
      </div>

      <div className="grid md:grid-cols-3 gap-5">
        <div className="bg-panel border border-edge rounded-xl p-5">
          <h2 className="text-sm font-semibold mb-3">Summary</h2>
          <dl className="text-sm space-y-1.5 text-slate-300">
            <Row k="Threat Score" v={`${ioc.threat_score} / 100`} />
            <Row k="Severity" v={ioc.severity} />
            <Row k="Confidence" v={ioc.confidence_score} />
            <Row k="Source" v={ioc.source} />
            <Row k="Feeds" v={ioc.feed_count} />
            <Row k="Malware" v={ioc.malware_family || "—"} />
            <Row k="Country" v={ioc.country || "—"} />
            <Row k="ASN" v={ioc.asn || "—"} />
            <Row k="Tags" v={(ioc.tags || []).join(", ") || "—"} />
          </dl>
          <a href={`/api/reports/ioc/${id}.pdf`}
            className="inline-block mt-3 text-sm text-blue-300 hover:underline">Export PDF report ↓</a>
        </div>

        <div className="bg-panel border border-edge rounded-xl p-5">
          <h2 className="text-sm font-semibold mb-3">Enrichment</h2>
          <div className="text-xs font-mono text-slate-300 space-y-1 max-h-72 overflow-auto">
            {Object.entries(ioc.enrichment?.data || {}).map(([k, v]) => (
              <div key={k}><span className="text-slate-500">{k}:</span> {defangBlob(JSON.stringify(v))}</div>
            ))}
          </div>
          <div className="text-xs text-slate-500 mt-2">
            Providers: {(ioc.enrichment?.providers || []).join(", ")}
          </div>
        </div>

        <div className="bg-panel border border-edge rounded-xl p-5">
          <h2 className="text-sm font-semibold mb-3">Investigation</h2>
          <select value={status} onChange={(e) => setStatus(e.target.value)}
            className="w-full bg-ink border border-edge rounded px-2 py-1.5 text-sm mb-3">
            {STATUSES.map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}
          </select>
          <textarea value={notes} onChange={(e) => setNotes(e.target.value)} rows={6}
            placeholder="Analyst notes…"
            className="w-full bg-ink border border-edge rounded px-2 py-1.5 text-sm mb-3" />
          <button onClick={save} className="bg-blue-600 hover:bg-blue-500 rounded px-4 py-2 text-sm w-full">
            Save investigation
          </button>
        </div>
      </div>

      <div className="grid md:grid-cols-2 gap-5">
        <div className="bg-panel border border-edge rounded-xl p-5">
          <h2 className="text-sm font-semibold mb-3">Related Indicators</h2>
          {w.relationships.length === 0 && <div className="text-slate-500 text-sm">None</div>}
          <ul className="text-sm space-y-1">
            {w.relationships.map((r: any) => (
              <li key={r.id} className="text-slate-300">
                #{r.source_ioc_id} <span className="text-blue-400">{r.relationship_type}</span> #{r.target_ioc_id}
              </li>
            ))}
          </ul>
        </div>
        <div className="bg-panel border border-edge rounded-xl p-5">
          <h2 className="text-sm font-semibold mb-3">Alerts</h2>
          {w.alerts.length === 0 && <div className="text-slate-500 text-sm">None</div>}
          <ul className="text-sm space-y-2">
            {w.alerts.map((a: any) => (
              <li key={a.id} className="border-l-2 pl-2" style={{ borderColor: "#f85149" }}>
                <span className="font-medium">{a.rule}</span> — <span className="text-slate-400">{a.description}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}

function Row({ k, v }: { k: string; v: any }) {
  return (
    <div className="flex justify-between gap-4">
      <dt className="text-slate-500">{k}</dt>
      <dd className="text-right capitalize">{String(v)}</dd>
    </div>
  );
}
