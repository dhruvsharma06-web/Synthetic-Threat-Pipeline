export const NOT_MEASURED = "not measured";

const missing = (v) => v === null || v === undefined || v === "" || Number.isNaN(v);

export const text = (v) => (missing(v) ? NOT_MEASURED : String(v));

export const num = (v) =>
  typeof v !== "number" || Number.isNaN(v) ? text(v) : Number.isInteger(v) ? v.toLocaleString() : v.toFixed(3);

export const pct = (v) => (typeof v === "number" ? `${Math.round(v * 100)}%` : NOT_MEASURED);

const TYPES = {
  ssh_brute: "SSH brute force", ssh_postlogin: "SSH post-login activity", ftp_brute: "FTP brute force",
  ftp_upload: "FTP upload", sqli: "SQL injection", xss: "Cross-site scripting",
  dirscan: "Directory scan", traversal: "Path traversal", cmdi: "Command injection",
};

export const typeName = (type) => TYPES[type] ?? type;

export function alertTitle(a) {
  if (a.attack_type) return typeName(a.attack_type);
  return a.model_kind === "isolation_forest" ? "Anomalous traffic" : "Attack (type not determined)";
}

export function time(value) {
  if (missing(value)) return NOT_MEASURED;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleTimeString();
}

export function dateTime(value) {
  if (missing(value)) return NOT_MEASURED;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleString();
}

export const lokiDate = (ns) => new Date(Number(ns.slice(0, -6)));
