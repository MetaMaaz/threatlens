import { Navigate, Route, Routes } from "react-router-dom";
import WakeGate from "./WakeGate";
import Layout from "./components/Layout";
import Login from "./pages/Login";
import Dashboard from "./pages/Dashboard";
import IOCs from "./pages/IOCs";
import IOCDetail from "./pages/IOCDetail";
import Graph from "./pages/Graph";
import Alerts from "./pages/Alerts";
import Admin from "./pages/Admin";

function RequireAuth({ children }: { children: JSX.Element }) {
  const token = localStorage.getItem("tl_token");
  return token ? children : <Navigate to="/login" replace />;
}

export default function App() {
  return (
    <WakeGate>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route
          path="/"
          element={
            <RequireAuth>
              <Layout />
            </RequireAuth>
          }
        >
          <Route index element={<Dashboard />} />
          <Route path="iocs" element={<IOCs />} />
          <Route path="iocs/:id" element={<IOCDetail />} />
          <Route path="graph" element={<Graph />} />
          <Route path="alerts" element={<Alerts />} />
          <Route path="admin" element={<Admin />} />
        </Route>
      </Routes>
    </WakeGate>
  );
}
