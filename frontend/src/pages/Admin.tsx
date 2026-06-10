import { useEffect, useState } from "react";
import api from "../api";

export default function Admin() {
  const [users, setUsers] = useState<any[]>([]);
  const [logs, setLogs] = useState<any[]>([]);
  const [form, setForm] = useState({ username: "", email: "", password: "", role: "analyst" });
  const [msg, setMsg] = useState("");

  const load = () => {
    api.get("/users").then((r) => setUsers(r.data)).catch(() => {});
    api.get("/users/audit-logs").then((r) => setLogs(r.data)).catch(() => {});
  };
  useEffect(() => { load(); }, []);

  const create = async () => {
    setMsg("");
    try { await api.post("/users", form); setForm({ username: "", email: "", password: "", role: "analyst" }); load(); }
    catch (e: any) { setMsg(e.response?.data?.detail || "Failed"); }
  };

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold">Administration</h1>

      <div className="grid md:grid-cols-2 gap-6">
        <div className="bg-panel border border-edge rounded-xl p-5">
          <h2 className="text-sm font-semibold mb-3">Users</h2>
          <table className="w-full text-sm mb-4">
            <thead className="text-slate-400 text-left"><tr><th>User</th><th>Email</th><th>Role</th></tr></thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id} className="border-t border-edge">
                  <td className="py-1.5">{u.username}</td><td className="text-slate-400">{u.email}</td>
                  <td className="capitalize">{u.role}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="space-y-2 border-t border-edge pt-3">
            <div className="grid grid-cols-2 gap-2">
              <input placeholder="username" value={form.username}
                onChange={(e) => setForm({ ...form, username: e.target.value })}
                className="bg-ink border border-edge rounded px-2 py-1.5 text-sm" />
              <input placeholder="email" value={form.email}
                onChange={(e) => setForm({ ...form, email: e.target.value })}
                className="bg-ink border border-edge rounded px-2 py-1.5 text-sm" />
              <input placeholder="password" type="password" value={form.password}
                onChange={(e) => setForm({ ...form, password: e.target.value })}
                className="bg-ink border border-edge rounded px-2 py-1.5 text-sm" />
              <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}
                className="bg-ink border border-edge rounded px-2 py-1.5 text-sm">
                <option value="analyst">analyst</option><option value="admin">admin</option>
              </select>
            </div>
            <button onClick={create} className="bg-blue-600 hover:bg-blue-500 rounded px-4 py-2 text-sm w-full">
              Create user
            </button>
            {msg && <div className="text-red-400 text-xs">{msg}</div>}
          </div>
        </div>

        <div className="bg-panel border border-edge rounded-xl p-5">
          <h2 className="text-sm font-semibold mb-3">Audit Log</h2>
          <div className="text-xs font-mono space-y-1 max-h-96 overflow-auto">
            {logs.map((l) => (
              <div key={l.id} className="text-slate-300">
                <span className="text-slate-500">{l.created_at.slice(0, 19).replace("T", " ")}</span>{" "}
                <span className="text-blue-300">{l.username}</span>{" "}
                <span className="text-amber-300">{l.action}</span>{" "}
                <span className="text-slate-400">{l.detail || ""}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
