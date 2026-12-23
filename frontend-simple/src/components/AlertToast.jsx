import { useState } from "react";
import { alertTitle, pct } from "../format";

const id = (a) => `${a.src_ip}|${a.window}|${a.window_end}`;
const SEEN_LIMIT = 5000;

// Announces a flagged window that arrived after the page was opened. Old ones are not announced.
export default function AlertToast({ alerts }) {
  const [previous, setPrevious] = useState(null);
  const [seen, setSeen] = useState(() => new Set());
  const [latest, setLatest] = useState(null);
  const [openedAt, setOpenedAt] = useState(""); // newest score in the first answer
  if (alerts && alerts !== previous) {
    const fresh = previous && alerts.find((alert) => !seen.has(id(alert)) && alert.scored_at > openedAt);
    const keys = alerts.map(id);
    const nextSeen = new Set(seen);
    for (const key of keys) {
      nextSeen.delete(key);
      nextSeen.add(key);
    }
    setSeen(new Set([...nextSeen].slice(-SEEN_LIMIT)));
    if (!previous) setOpenedAt(alerts.map((alert) => alert.scored_at).sort().at(-1) ?? "");
    setPrevious(alerts);
    if (fresh) setLatest(fresh);
  }
  return (
    <div role="status" aria-live="polite">
      {latest && (
        <div className="toast">
          <span><strong>New alert:</strong> {alertTitle(latest)} from {latest.src_ip}, {pct(latest.confidence)}</span>
          <button type="button" onClick={() => setLatest(null)}>Dismiss</button>
        </div>
      )}
    </div>
  );
}
