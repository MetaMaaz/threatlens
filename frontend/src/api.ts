import axios from "axios";

const api = axios.create({ baseURL: "/api" });

api.interceptors.request.use((cfg) => {
  const token = localStorage.getItem("tl_token");
  if (token) cfg.headers.Authorization = `Bearer ${token}`;
  return cfg;
});

api.interceptors.response.use(
  (r) => r,
  (err) => {
    if (err.response?.status === 401 && !location.pathname.includes("login")) {
      localStorage.removeItem("tl_token");
      location.href = "/login";
    }
    return Promise.reject(err);
  }
);

export default api;

export const riskColor = (level?: string) =>
  ({ Low: "#3fb950", Medium: "#d29922", High: "#f0883e", Critical: "#f85149" }[level || ""] || "#8b949e");

export const typeColor = (t: string) =>
  ({ ipv4: "#58a6ff", ipv6: "#79c0ff", domain: "#bc8cff", url: "#ff9bce",
     email: "#ffa657", md5: "#56d364", sha1: "#56d364", sha256: "#56d364",
     malware: "#f85149" }[t] || "#8b949e");
