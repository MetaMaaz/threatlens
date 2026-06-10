import { useState } from "react";
import { useNavigate } from "react-router-dom";
import api from "../api";

export default function Login() {
  const [username, setU] = useState("admin");
  const [password, setP] = useState("admin123");
  const [err, setErr] = useState("");
  const nav = useNavigate();

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    try {
      const body = new URLSearchParams({ username, password });
      const { data } = await api.post("/auth/login", body);
      localStorage.setItem("tl_token", data.access_token);
      localStorage.setItem("tl_role", data.role);
      localStorage.setItem("tl_user", data.username);
      nav("/");
    } catch {
      setErr("Invalid username or password");
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center">
      <form onSubmit={submit} className="bg-panel border border-edge rounded-xl p-8 w-96 space-y-4">
        <div className="text-center">
          <div className="text-3xl">🛡️</div>
          <h1 className="text-xl font-bold mt-2">ThreatLens</h1>
          <p className="text-xs text-slate-400">Sign in to the intelligence platform</p>
        </div>
        <input className="w-full bg-ink border border-edge rounded px-3 py-2 text-sm"
          value={username} onChange={(e) => setU(e.target.value)} placeholder="Username" />
        <input type="password" className="w-full bg-ink border border-edge rounded px-3 py-2 text-sm"
          value={password} onChange={(e) => setP(e.target.value)} placeholder="Password" />
        {err && <div className="text-red-400 text-sm">{err}</div>}
        <button className="w-full bg-blue-600 hover:bg-blue-500 rounded py-2 text-sm font-medium">
          Sign in
        </button>
        <div className="text-xs text-slate-500 text-center">
          Demo: <b>admin / admin123</b> &nbsp;·&nbsp; <b>analyst / analyst123</b>
        </div>
      </form>
    </div>
  );
}
