import { isIPv4 } from "./ip";

// One Loki line -> { ip, message, username, password, command }. Formats: docs/CONTRACT.md C4.

function cowrie(line) {
  const d = JSON.parse(line);
  const out = { ip: d.src_ip, username: d.username, password: d.password };
  const event = String(d.eventid || "event").replace(/^cowrie\./, "");
  if (event.startsWith("command")) {
    out.command = d.input;
    out.message = `Command: ${d.input ?? ""}`;
  } else if (event.startsWith("login")) {
    out.message = `Login ${event.endsWith("success") ? "succeeded" : "failed"}: ${d.username ?? "?"} / ${d.password ?? "?"}`;
  } else {
    out.message = d.message ? String(d.message) : event.replace(/[._]/g, " ");
  }
  return out;
}

function web(line) {
  const request = line.match(/"([A-Z]+) (\S+)[^"]*" (\d{3})/);
  const body = line.match(/ body="(.*)"\s*$/)?.[1];
  const form = body ? new URLSearchParams(body) : null;
  return {
    ip: line.split(" ", 1)[0],
    command: request ? `${request[1]} ${request[2]}` : undefined,
    username: form?.get("username") ?? undefined,
    password: form?.get("password") ?? undefined,
    message: request ? `${request[1]} ${request[2]} (${request[3]})` : line,
  };
}

function vsftpd(line) {
  const ip = line.match(/Client "(?:::ffff:)?([\d.]+)"/)?.[1];
  const ftp = line.match(/FTP command: Client "[^"]*", "(.*)"/)?.[1];
  const [, verb, arg] = ftp?.match(/^(\S+) ?(.*)$/) ?? [];
  const user = line.match(/\] \[([^\]]+)\] /)?.[1];
  return {
    ip,
    username: verb === "USER" ? arg : user,
    password: verb === "PASS" && arg !== "<password>" ? arg : undefined,
    command: ftp && verb !== "USER" && verb !== "PASS" ? ftp : undefined,
    message: line.replace(/^.*?\[pid \d+\] /, "").replace(/::ffff:/g, ""),
  };
}

function victim(line) {
  const login = line.match(/(Failed login attempt|Successful login) - User: (.*) - IP: ([\d.]+)/);
  if (login) return { ip: login[3], username: login[2], message: `${login[1]}: ${login[2]}` };
  const request = line.match(/Request - (\S+) (\S+) - Status: (\d{3}) - IP: ([\d.]+)/);
  if (request) {
    const command = `${request[1]} ${request[2]}`;
    return { ip: request[4], command, message: `${command} (${request[3]})` };
  }
  return { ip: line.match(/IP: ([\d.]+)/)?.[1], message: line };
}

const PARSERS = { cowrie, dvwa: web, sar2html: web, vsftpd, victim };

export function parseEntry(entry) {
  let parsed;
  try {
    parsed = (PARSERS[entry.job] ?? ((line) => ({ message: line })))(entry.line);
  } catch {
    parsed = { message: entry.line };
  }
  return { ...entry, ...parsed, ip: isIPv4(parsed.ip) ? parsed.ip : null };
}
