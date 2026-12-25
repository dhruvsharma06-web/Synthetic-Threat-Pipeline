const env = import.meta.env;

export const LOKI_URL = env.VITE_LOKI_URL || "http://localhost:3200";
export const API_URL = env.VITE_API_URL || "http://localhost:8000";
export const API_KEY = env.VITE_API_READ_KEY || "";
export const DEMO = env.VITE_DEMO === "true"; // public site without a lab behind it
export const WINDOW_MINUTES = parseInt(env.VITE_ALERT_WINDOW_MINUTES || "5", 10) || 5;

export const ALL_JOBS = '{job=~"cowrie|dvwa|vsftpd|sar2html|victim|suricata"}';
export const WAZUH_ALERTS = '{job="wazuh"} | json level="rule.level", a="data.srcip", b="data.src_ip" | level >= 5 | (a != "" or b != "")';
export const FAST_MS = 500;
export const EVENTS_MS = 3000;
export const CARD_MS = 30000;
export const LOG_LIMIT = 500;
export const WAZUH_LIMIT = 2000; // grouped before they are shown, so one noisy address must not fill the page
