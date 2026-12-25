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
  [null, null, 0.97, ftp("[demo] OK LOGIN: IP")],
  [null, null, 0.99, web("/login.php")],
];
const NORMAL = BOTS.flatMap(([type], i) => (type ? [] : [i]));
const ATTACK = BOTS.flatMap(([type], i) => (type ? [i] : []));
// Repeatable noise between 0 and 1, so every poll sees the same history.
const noise = (n) => Math.abs(Math.sin(n * 12.9898) * 43758.5453) % 1;
const pick = (list, n) => list[Math.floor(noise(n) * list.length)];
const ipOf = (bot) => `172.30.66.${100 + bot}`;
const iso = (ms) => new Date(ms).toISOString();

// One sample in three is an attack.
const botOf = (n) => pick(noise(n + 500) < 0.35 ? ATTACK : NORMAL, n);

// Sample n is scored at START + (n - 40) * 8 s, so a new one appears every 8 seconds.
function windows() {
  const last = 40 + Math.floor((Date.now() - START) / 8000);
  return Array.from({ length: 120 }, (_, i) => last - i).filter((n) => n >= 0).map((n) => {
    const bot = botOf(n);
    const [type, severity, confidence] = BOTS[bot];
    const at = iso(START + (n - 40) * 8000);
    return {
      src_ip: ipOf(bot), window: ["1min", "5min", "15min"][n % 3], window_end: at, last_event: at, scored_at: at,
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

const WAZUH_RULES = {
  ssh_brute: ["100012", 10, "SSH: password guessing"],
  sqli: ["100030", 8, "Web: SQL injection"],
  ftp_brute: ["11451", 10, "vsftpd: FTP brute force (multiple failed logins)."],
  dirscan: ["31151", 10, "Multiple web server 400 error codes from same source ip."],
  xss: ["100031", 8, "Web: cross-site scripting"],
  ssh_postlogin: ["100014", 5, "SSH: command typed"],
  traversal: ["100032", 8, "Web: path traversal"],
  cmdi: ["100033", 10, "Web: command injection"],
  ftp_upload: ["100021", 10, "FTP: script or program uploaded"],
};
const LOG_FILES = { cowrie: "cowrie.json", dvwa: "access.log", vsftpd: "vsftpd.log" };

export function lokiEntries(query, minutes, limit) {
  const ip = query.match(/\|= "(.+)"/)?.[1];
  const wazuh = query.startsWith('{job="wazuh"}');
  const now = Math.floor(Date.now() / 1000);
  // Steady normal visits, plus the traffic behind each attack sample in the 8 seconds before it is scored.
  return Array.from({ length: Math.min(minutes, 90) * 60 }, (_, i) => now - i)
    .flatMap((second) => {
      const n = Math.ceil((second * 1000 - START) / 8000) + 40;
      const sample = botOf(n);
      const attack = n >= 0 && BOTS[sample][0] && noise(second) < 0.85;
      if (!attack && noise(second + 0.5) > 0.4) return [];
      const bot = attack ? sample : pick(NORMAL, second);
      const [job, line] = BOTS[bot][3](ipOf(bot));
      const ts = `${BigInt(second) * 1000000000n}`;
      if (!wazuh) return [{ ts, job, line, ip: ipOf(bot) }];
      if (!attack) return [];
      const [id, level, description] = WAZUH_RULES[BOTS[bot][0]];
      return [{ ts, job: "wazuh", ip: ipOf(bot), line: JSON.stringify({
        timestamp: iso(second * 1000).replace("Z", "+0000"),
        rule: { id, level, description },
        agent: { name: "demo" },
        data: { [job === "cowrie" ? "src_ip" : "srcip"]: ipOf(bot) },
        location: `/var/log/shared_logs/${job}/${LOG_FILES[job]}`,
      }) }];
    })
    .filter((e) => !ip || e.ip === ip)
    .slice(0, limit);
}
