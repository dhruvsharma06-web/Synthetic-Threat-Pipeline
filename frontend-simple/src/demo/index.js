// Stand-in for the lab on the public site, used only when built with VITE_DEMO=true.
// The two cards come from a real range run. Alerts and events are made-up samples.
import dataCard from "./data_card.json";
import modelCard from "./model_card.json";

const START = Date.now();
const web = (path) => (ip) => ["dvwa", `${ip} - - [demo] "GET ${path} HTTP/1.1" 200 512 "-" "demo-bot"`];
const ssh = (event) => (ip) => ["cowrie", JSON.stringify({ src_ip: ip, ...event })];
const ftp = (text) => (ip) => ["vsftpd", `[pid 7] ${text.replace("IP", `Client "${ip}"`)}`];
// One address per traffic type: [type or null for normal, severity, confidence, log line]
const BOTS = [
  ["ssh_brute", "critical", 0.98, ssh({ eventid: "cowrie.login.failed", username: "root", password: "123456" })],
  [null, null, 0.99, web("/about.php")],
  ["sqli", "critical", 0.99, web("/vulnerabilities/sqli/?id=1%27+OR+1%3D1")],
  ["ftp_brute", "critical", 0.97, ftp("[admin] FAIL LOGIN: IP")],
  ["dirscan", "medium", 0.88, web("/backup.zip")],
  [null, null, 0.98, web("/index.php")],
  ["xss", "high", 0.94, web("/vulnerabilities/xss_r/?name=%3Cscript%3E")],
  ["ssh_postlogin", "critical", 0.96, ssh({ eventid: "cowrie.command.input", input: "uname -a" })],
  ["traversal", "high", 0.93, web("/vulnerabilities/fi/?page=../../etc/passwd")],
  ["cmdi", "critical", 0.99, web("/vulnerabilities/exec/?ip=127.0.0.1%3Bid")],
  ["ftp_upload", "medium", 0.89, ftp("[demo] OK UPLOAD: IP, \"/upload/tool.sh\"")],
];
const ipOf = (n) => `172.30.66.${100 + (n % BOTS.length)}`;
const iso = (ms) => new Date(ms).toISOString();

// Sample n is scored at START + (n - 40) * 8 s, so a new one appears every 8 seconds.
function windows() {
  const last = 40 + Math.floor((Date.now() - START) / 8000);
  return Array.from({ length: 120 }, (_, i) => last - i).filter((n) => n >= 0).map((n) => {
    const [type, severity, confidence] = BOTS[n % BOTS.length];
    const at = iso(START + (n - 40) * 8000);
    return {
      src_ip: ipOf(n), window: ["1min", "5min", "15min"][n % 3], window_end: at, last_event: at, scored_at: at,
      events: 9 + ((n * 7) % 40), prediction: type ? 1 : 0, confidence, attack_type: type, severity: severity ?? "none",
    };
  });
}

function count(items, key) {
  return items.reduce((all, item) => ({ ...all, [item[key]]: (all[item[key]] ?? 0) + 1 }), {});
}

export function apiGet(path) {
  const { pathname, searchParams } = new URL(path, "http://demo");
  if (pathname === "/model") return modelCard;
  if (pathname === "/data-card") return dataCard;
  const all = windows();
  const flagged = all.filter((w) => w.prediction);
  if (pathname === "/stats") {
    return { windows: all.length, flagged: flagged.length, normal: all.length - flagged.length,
      by_type: count(flagged, "attack_type"), by_severity: count(flagged, "severity") };
  }
  const ip = searchParams.get("src_ip");
  const shown = searchParams.get("include_normal") ? all : flagged;
  return { alerts: shown.filter((w) => !ip || w.src_ip === ip).slice(0, Number(searchParams.get("limit"))) };
}

export function lokiEntries(query) {
  const ip = query.match(/\|= "(.+)"/)?.[1];
  const now = Math.floor(Date.now() / 3000);
  return Array.from({ length: 100 }, (_, i) => now - i)
    .map((n) => {
      const [job, line] = BOTS[n % BOTS.length][3](ipOf(n));
      return { ts: `${BigInt(n) * 3000000000n}`, job, line, ip: ipOf(n) };
    })
    .filter((e) => !ip || e.ip === ip);
}
