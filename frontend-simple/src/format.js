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

const PLAIN = {
  baseline_rules: "Simple rules", baseline_v1_3feat: "Version 1", isolation_forest: "Isolation forest",
  logreg: "Logistic regression", random_forest: "Random forest", lightgbm: "LightGBM",
  iat_mean: "Average gap between events", iat_std: "Variation in gaps", payload_encoded: "Encoded input",
  distinct_payloads: "Different inputs", payload_len_mean: "Input length", payload_special: "Special characters",
  distinct_usernames: "Different usernames", distinct_passwords: "Different passwords", distinct_urls: "Different pages",
  events: "Number of events", failed_login_ratio: "Share of failed logins",
};
// Everyday name for a model or feature; unknown ones keep their code name.
export const plain = (name) => PLAIN[name] ?? name;
