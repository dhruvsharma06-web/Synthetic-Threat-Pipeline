import { isIPv4 } from "./ip";

export const wazuhSeverity = (level) => level >= 10 ? "high" : level >= 7 ? "medium" : "low";

export function wazuhGroups(entries) {
  const groups = new Map();
  for (const { line, ts } of entries) {
    let alert;
    try {
      alert = JSON.parse(line);
    } catch {
      continue;
    }
    const ip = [alert?.data?.srcip, alert?.data?.src_ip]
      .map((value) => typeof value === "string" ? value.replace(/^::ffff:/i, "") : null)
      .find(isIPv4);
    const { id, description: title, level } = alert?.rule ?? {};
    if (!ip || !/^\d+$/.test(String(id)) || typeof title !== "string" || !title || !Number.isFinite(level)) continue;
    const key = `${ip}|${id}`;
    const group = groups.get(key);
    const count = (group?.count ?? 0) + 1;
    if (!group || ts > group.ts) groups.set(key, { ip, id: String(id), title, level, count, ts });
    else group.count = count;
  }
  return [...groups.values()].sort((a, b) => b.ts.localeCompare(a.ts));
}
