import { useState } from "react";
import { alertTitle, pct } from "../format";

const id = (a) => `${a.src_ip}|${a.window}|${a.window_end}`;

// Announces a flagged window that arrived after the page was opened. Old ones are not announced.
export default function AlertToast({ alerts }) {
  const [baseline, setBaseline] = useState(null);
  const latest = alerts?.[0];
  if (alerts && baseline === null) setBaseline(latest ? id(latest) : "");
  const open = latest && baseline !== null && id(latest) !== baseline;
  return (
    <div role="status" aria-live="polite">
      {open && (
        <div className="toast">
          <span><strong>New alert:</strong> {alertTitle(latest)} from {latest.src_ip}, {pct(latest.confidence)}</span>
          <button type="button" onClick={() => setBaseline(id(latest))}>Dismiss</button>
        </div>
      )}
    </div>
  );
}
