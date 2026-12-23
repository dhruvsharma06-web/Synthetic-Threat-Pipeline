import { WINDOW_MINUTES, LOG_LIMIT } from "../config";
import { num } from "../format";

export default function StatRow({ stats, statsState, eventCount }) {
  const show = (v) => (!stats && statsState !== "ok" ? "..." : num(v));
  const events = eventCount === null ? "..." : eventCount >= LOG_LIMIT ? `${LOG_LIMIT}+` : num(eventCount);
  const items = [
    ["Flagged windows", show(stats?.flagged)],
    ["Critical", show(stats ? stats.by_severity?.critical ?? 0 : undefined)],
    ["Normal windows", show(stats?.normal)],
    ["Scored windows", show(stats?.windows)],
    [`Events, last ${WINDOW_MINUTES} min`, events],
  ];
  return (
    <dl className="stats">
      {items.map(([label, value]) => (
        <div key={label} className="stat">
          <dt>{label}</dt>
          <dd className={value === "not measured" ? "stat-missing" : ""}>{value}</dd>
        </div>
      ))}
    </dl>
  );
}
