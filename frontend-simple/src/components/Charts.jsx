import { useId } from "react";
import { lokiDate, num, time } from "../format";
import { LOG_LIMIT, WINDOW_MINUTES } from "../config";
import { verdictOf } from "../verdicts";
import Icon from "./Icon";

export const percentText = value => Number.isFinite(value) ? Math.round(value * 1000) / 10 + "%" : "not measured";

export function Ring({ value }) {
  const id = useId();
  if (!Number.isFinite(value)) return <p className="note">not measured</p>;
  return (
    <div className="ring" role="img" aria-label={percentText(value)}>
      <svg viewBox="0 0 120 120" aria-hidden="true">
        <defs>
          <linearGradient id={id} x2="0" y2="1">
            <stop stopColor="#ff4b55" />
            <stop offset="1" stopColor="#d50d1b" />
          </linearGradient>
        </defs>
        <circle cx="60" cy="60" r="54" />
        {value > 0 && <circle cx="60" cy="60" r="54" stroke={`url(#${id})`} pathLength="100" strokeLinecap="round"
          strokeDasharray={value * 100 + " 100"} transform="rotate(-90 60 60)" />}
      </svg>
      <strong>{percentText(value)}</strong>
    </div>
  );
}

export function Bars({ rows, percent, best, icons }) {
  if (!rows.length) return <p className="note">not measured</p>;
  const max = percent ? 1 : Math.max(0, ...rows.map(([, n]) => n).filter(Number.isFinite)) || 1;
  return (
    <ul className="bars">
      {rows.map(([name, n, icon]) => (
        <li key={name}>
          {icons && <span className="tile"><Icon name={icon} /></span>}
          <div className="grow">
            <div className="pair"><span>{name}</span><b>{percent ? percentText(n) : num(n)}</b></div>
            {Number.isFinite(n) && <div className="track" aria-hidden="true">
              <i className={best && name !== best ? "other" : ""} style={{ width: n / max * 100 + "%" }} />
            </div>}
          </div>
        </li>
      ))}
    </ul>
  );
}

export function Labels({ rows }) {
  if (!rows.length) return <p className="note">not measured</p>;
  const total = rows.reduce((sum, [, n]) => Number.isFinite(n) ? sum + n : NaN, 0);
  return <>
    {total > 0 && <div className="split" aria-hidden="true">
      {rows.map(([name, n]) => <i key={name} className={name} style={{ width: n / total * 100 + "%" }} />)}
    </div>}
    <ul>{rows.map(([name, n]) => <li key={name} className="pair label">
      <i className={name} /><span className="grow">{name}</span><b>{num(n)}</b>
    </li>)}</ul>
  </>;
}

export function Traffic({ events, verdicts }) {
  const stamps = events?.map(e => +lokiDate(e.ts)) ?? [];
  const first = Math.min(...stamps);
  const last = Math.max(...stamps);
  const buckets = Array.from({ length: first === last ? 1 : 30 }, () => ({ total: 0, attacks: 0 }));
  stamps.forEach((stamp, i) => {
    const index = Math.min(29, Math.floor((stamp - first) / (last - first || 1) * 30));
    const bucket = buckets[index];
    if (!bucket) return;
    bucket.total++;
    if (verdictOf(verdicts.get(events[i].ip)) === "attack") bucket.attacks++;
  });
  const peak = Math.max(...buckets.map(b => b.total));
  return (
    <section className="panel traffic wide">
      <div className="card-head"><h2>Traffic</h2><span>last {WINDOW_MINUTES} min</span></div>
      <strong className="total">{!events ? "..." : events.length >= LOG_LIMIT ? LOG_LIMIT + "+" : num(events.length)}</strong>
      {peak > 0 && <>
        <ul className="timeline" aria-label="Traffic by time">
          {buckets.map(({ total, attacks }, i) => {
            const label = time(first + i * (last - first) / buckets.length) + ": " + total + " events, " + attacks + " attack";
            return <li key={i} title={label} aria-label={label} style={{ height: total / peak * 100 + "%" }}>
              <i style={{ height: attacks / (total || 1) * 100 + "%" }} />
            </li>;
          })}
        </ul>
        <div className="pair axis"><span>{time(first)}</span><span>{time(last)}</span></div>
      </>}
    </section>
  );
}
