import { useMemo } from "react";
import { apiGet, lokiEntries } from "../api";
import { ALL_JOBS, CARD_MS, EVENTS_MS, WINDOW_MINUTES } from "../config";
import { num, typeName } from "../format";
import { usePoll } from "../hooks/usePoll";
import { parseEntry } from "../logs";
import { verdicts as buildVerdicts } from "../verdicts";
import AlertList from "../components/AlertList";
import { Traffic } from "../components/Charts";
import Story, { Metric } from "../home/Story";
import Icon from "../components/Icon";

const loadCard = (signal) => apiGet("/data-card", signal);
const loadEvents = async (signal) => (await lokiEntries(ALL_JOBS, WINDOW_MINUTES, signal)).map(parseEntry);
const loadScored = async (signal) => (await apiGet("/alerts?limit=500&include_normal=true", signal)).alerts ?? [];

// measured in the 2026-12-23 two-hour range run, 0.83 s to the API plus up to 0.5 s of polling
const SLOWEST_ALERT = "1.3 s";
const steps = [
  ["Trap", "Fake servers wait to be attacked and log everything."],
  ["Learn", "A model trains on traffic from our own attack and normal bots."],
  ["Alert", "Each address is scored live, with the attack named."],
];

function Preview({ alerts, onSelectIp }) {
  const events = usePoll(loadEvents, EVENTS_MS);
  const scored = usePoll(loadScored, EVENTS_MS);
  const verdicts = useMemo(() => buildVerdicts(scored.data ?? [], alerts ?? []), [scored.data, alerts]);

  return (
    <figure className="preview">
      <div className="panel">
        <Traffic events={events.data} verdicts={verdicts} />
        <AlertList alerts={alerts?.slice(0, 4) ?? []} onSelectIp={onSelectIp} />
      </div>
      <figcaption>Sample data</figcaption>
    </figure>
  );
}

function HomeView({ alerts, onSelectIp, source }) {
  const { data, state } = usePoll(loadCard, CARD_MS);
  const types = data?.attack_events_by_type && Object.keys(data.attack_events_by_type);
  const measure = value => state === "loading" ? "..." : num(value);

  return (
    <div className="home">
      <section className="intro">
        <div>
          <h2>See the attack while it happens.</h2>
          <p>A honeypot lab that records break-in attempts, names the attack, and raises an alert in under two seconds.</p>
          <div className="actions">
            <a href="#/live">Open dashboard</a>
            <a href={source}>View code</a>
          </div>
        </div>
      </section>
      <Story steps={steps} duration={SLOWEST_ALERT} alerts={alerts.data} onSelectIp={onSelectIp} />
      <Preview alerts={alerts.data} onSelectIp={onSelectIp} />
      <dl className="metrics">
        <div><dt>Labelled events</dt><Metric value={data?.events_labelled} label={measure(data?.events_labelled)} /></div>
        <div><dt>Attack types</dt><Metric value={types?.length} label={measure(types?.length)} /></div>
        <div><dt>Slowest alert, log to screen</dt><Metric value={SLOWEST_ALERT} label={SLOWEST_ALERT} /></div>
      </dl>
      <section className="recognise">
        <h2>What it recognises</h2>
        <ul className="panel recognition">
          {types?.map(type => (
            <li key={type}><span className="tile"><Icon name={type} /></span>{typeName(type)}</li>
          )) ?? <li>{measure(null)}</li>}
        </ul>
      </section>
      <footer>
        Tested on scripted lab bots, not on real attackers.
        <div><a href="#/model">See the results</a></div>
      </footer>
    </div>
  );
}

export default import.meta.env.VITE_DEMO === "true" ? HomeView : null;
