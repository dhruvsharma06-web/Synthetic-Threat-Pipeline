import { WINDOW_MINUTES, LOG_LIMIT } from "../config";
import { num } from "../format";

export default function StatRow({ stats, statsState, eventCount }) {
  const show = (v) => (!stats && statsState !== "ok" ? "..." : num(v));
  const events = eventCount === null ? "..." : eventCount >= LOG_LIMIT ? `${LOG_LIMIT}+` : num(eventCount);
  return (
    <Hero items={[
      ["Normal windows", show(stats?.normal)],
      ["Scored windows", show(stats?.windows)],
      [`Events, last ${WINDOW_MINUTES} min`, events],
    ]}>
      <div className="counts">
        {["Critical", "High", "Medium"].map(label => (
          <span key={label}>{label} <b>{show(stats?.by_severity ? stats.by_severity[label.toLowerCase()] ?? 0 : undefined)}</b></span>
        ))}
      </div>
      <h2><span>{show(stats?.flagged)}</span>Flagged windows</h2>
    </Hero>
  );
}

export function Hero({ title, items, children }) {
  return (
    <section className="hero">
      {title ? <h2>{title}</h2> : children}
      <dl className="stats">
        {items.map(([label, value]) => (
          <div key={label} className="stat">
            <dt>{label}</dt>
            <dd className={value === "not measured" ? "stat-missing" : ""}>{value}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
