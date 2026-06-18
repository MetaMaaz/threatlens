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

// Defang indicators before rendering so nothing on screen is clickable or
// resolvable: http://evil.com/x -> hxxp://evil[.]com/x, a@evil.com -> a[at]evil[.]com.
export const defang = (value?: string | null): string => {
  if (!value) return value ?? "";
  return value
    .replace(/\bhttps:\/\//gi, "hxxps://")
    .replace(/\bhttp:\/\//gi, "hxxp://")
    .replace(/\bftp:\/\//gi, "fxp://")
    .replace(/@/g, "[at]")
    .replace(/\./g, "[.]");
};

// Defang any indicator-looking substrings inside an arbitrary (stringified) blob.
export const defangBlob = (text: string): string =>
  text
    .replace(/\bhttps:\/\//gi, "hxxps://")
    .replace(/\bhttp:\/\//gi, "hxxp://")
    .replace(/\bftp:\/\//gi, "fxp://")
    .replace(/([a-z0-9-]+)\.([a-z]{2,})/gi, "$1[.]$2");

export const riskColor = (level?: string) =>
  ({ Low: "#3fb950", Medium: "#d29922", High: "#f0883e", Critical: "#f85149" }[level || ""] || "#8b949e");

export const typeColor = (t: string) =>
  ({ ipv4: "#58a6ff", ipv6: "#79c0ff", domain: "#bc8cff", url: "#ff9bce",
     email: "#ffa657", md5: "#56d364", sha1: "#56d364", sha256: "#56d364",
     malware: "#f85149" }[t] || "#8b949e");
