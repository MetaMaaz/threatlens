import { NavLink, Outlet, useNavigate } from "react-router-dom";

const links = [
  { to: "/", label: "Dashboard", end: true },
  { to: "/iocs", label: "Indicators" },
  { to: "/graph", label: "Threat Graph" },
  { to: "/alerts", label: "Alerts" },
  { to: "/admin", label: "Administration" },
];

export default function Layout() {
  const nav = useNavigate();
  const role = localStorage.getItem("tl_role");
  const user = localStorage.getItem("tl_user");
  const logout = () => {
    localStorage.clear();
    nav("/login");
  };
  return (
    <div className="flex min-h-screen">
      <aside className="w-60 bg-panel border-r border-edge flex flex-col">
        <div className="px-5 py-5 border-b border-edge">
          <div className="text-lg font-bold tracking-tight">🛡️ ThreatLens</div>
          <div className="text-xs text-slate-400">Threat Intelligence Platform</div>
        </div>
        <nav className="flex-1 p-3 space-y-1">
          {links
            .filter((l) => l.to !== "/admin" || role === "admin")
            .map((l) => (
              <NavLink
                key={l.to}
                to={l.to}
                end={l.end}
                className={({ isActive }) =>
                  `block px-3 py-2 rounded-md text-sm ${
                    isActive ? "bg-blue-600/20 text-blue-300" : "text-slate-300 hover:bg-edge"
                  }`
                }
              >
                {l.label}
              </NavLink>
            ))}
        </nav>
        <div className="p-4 border-t border-edge text-xs text-slate-400">
          <div className="text-slate-200">{user}</div>
          <div className="capitalize mb-2">{role}</div>
          <button onClick={logout} className="text-red-400 hover:underline">
            Sign out
          </button>
        </div>
      </aside>
      <main className="flex-1 p-6 overflow-auto">
        <Outlet />
      </main>
    </div>
  );
}
