import { useEffect, useRef } from "react";
import { apiGet, lokiEntries } from "./api";
import { ALL_JOBS } from "./config";
import { lokiDate, num } from "./format";
import { usePoll } from "./hooks/usePoll";
import { isIPv4 } from "./ip";
import { withKeys } from "./keys";
import { parseEntry } from "./logs";
import AlertList from "./components/AlertList";
import StateNote from "./components/StateNote";

const LOOKBACK_MINUTES = 24 * 60;
const HISTORY_LIMIT = 1000;
const REFRESH_MS = 5000;

const unique = (values) => [...new Set(values.filter(Boolean))];

function Tags({ title, values }) {
  return (
    <section>
      <h3>{title} ({values.length})</h3>
      {values.length === 0 ? <p className="note">None seen.</p> : (
        <ul className="chips">{values.map((v) => <li key={v}>{v}</li>)}</ul>
      )}
    </section>
  );
}

function History({ ip }) {
  const history = usePoll(async (signal) => {
    const entries = await lokiEntries(`${ALL_JOBS} |= "${ip}"`, LOOKBACK_MINUTES, signal, HISTORY_LIMIT);
    // |= is a substring match (.7 also hits .70), so keep exact matches only.
    return {
      events: entries.map(parseEntry).filter((e) => e.ip === ip),
      capped: entries.length >= HISTORY_LIMIT,
    };
  }, REFRESH_MS);
  const { events = [], capped } = history.data ?? {};
  return (
    <>
      <StateNote state={history.state} what="log (Loki)" hasData={!!history.data}
        empty={history.data && events.length === 0 && !capped ? "No events from this IP in the last 24 hours." : null} />
      {capped && <p className="note">Latest matches only; older events not loaded</p>}
      {events.length > 0 && (
        <>
          <p className="muted">
            {num(events.length)} {capped ? "events loaded" : "events in 24 h"}, {lokiDate(events.at(-1).ts).toLocaleString()} to{" "}
            {lokiDate(events[0].ts).toLocaleString()}
          </p>
          <Tags title="Usernames" values={unique(events.map((e) => e.username))} />
          <Tags title="Passwords" values={unique(events.map((e) => e.password))} />
          <Tags title="Commands and requests" values={unique(events.map((e) => e.command))} />
          <section>
            <h3>Event history</h3>
            <ul className="rows scroll-y">
              {withKeys(events).map(([key, e]) => (
                <li key={key} className="row">
                  <span className="muted">{lokiDate(e.ts).toLocaleTimeString()}</span>
                  <span className="job">{e.job}</span>
                  <span className="grow message wrap">{e.message}</span>
                </li>
              ))}
            </ul>
          </section>
        </>
      )}
    </>
  );
}

function ModelAlerts({ ip }) {
  const result = usePoll(async (signal) => {
    const { alerts = [] } = await apiGet(`/alerts?limit=500&src_ip=${encodeURIComponent(ip)}`, signal);
    return alerts;
  }, REFRESH_MS);
  return (
    <section>
      <h3>Model alerts</h3>
      <StateNote state={result.state} what="scoring" hasData={!!result.data}
        empty={result.data?.length === 0 ? "The model has not flagged this IP recently." : null} />
      <AlertList alerts={result.data ?? []} />
    </section>
  );
}

export default function AttackerProfile({ ip, onClose }) {
  const ref = useRef(null);

  // A modal <dialog> traps focus and closes on Escape; focus goes back to the opener.
  useEffect(() => {
    const opener = document.activeElement;
    const dialog = ref.current;
    if (!dialog.open) dialog.showModal();
    return () => {
      dialog.close();
      opener?.focus?.();
    };
  }, []);

  return (
    <dialog
      ref={ref}
      className="profile"
      aria-labelledby="profile-title"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      <header>
        <h2 id="profile-title">Attacker profile: {ip}</h2>
        <button type="button" onClick={onClose}>Close</button>
      </header>
      {isIPv4(ip) ? (
        <>
          <ModelAlerts ip={ip} />
          <History ip={ip} />
        </>
      ) : (
        <p className="note">Not a valid IPv4 address; no query was made.</p>
      )}
    </dialog>
  );
}
