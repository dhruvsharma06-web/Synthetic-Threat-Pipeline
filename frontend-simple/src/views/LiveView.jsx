import { useMemo } from "react";
import { apiGet, lokiEntries } from "../api";
import { ALL_JOBS, EVENTS_MS, WAZUH_ALERTS, WAZUH_LIMIT, WINDOW_MINUTES } from "../config";
import { usePoll } from "../hooks/usePoll";
import { parseEntry } from "../logs";
import { verdicts as buildVerdicts } from "../verdicts";
import AlertList from "../components/AlertList";
import EventList from "../components/EventList";
import StateNote from "../components/StateNote";
import WazuhList from "../components/WazuhList";
import { wazuhGroups } from "../wazuh";
import { num } from "../format";
import { percentText, Ring, Traffic } from "../components/Charts";
import { Hero } from "../components/StatRow";
import TypeBreakdown from "../components/TypeBreakdown";
import Icon from "../components/Icon";
import WorldMap from "../WorldMap";

const loadEvents = async (signal) => (await lokiEntries(ALL_JOBS, WINDOW_MINUTES, signal)).map(parseEntry);
const loadWazuh = async (signal) => wazuhGroups(await lokiEntries(WAZUH_ALERTS, WINDOW_MINUTES, signal, WAZUH_LIMIT));
const loadScored = async (signal) => (await apiGet("/alerts?limit=500&include_normal=true", signal)).alerts ?? [];

export default function LiveView({ alerts, stats, onSelectIp }) {
  const events = usePoll(loadEvents, EVENTS_MS);
  const wazuh = usePoll(loadWazuh, EVENTS_MS);
  const scored = usePoll(loadScored, EVENTS_MS);
  const flagged = alerts.data;
  const verdicts = useMemo(() => buildVerdicts(scored.data ?? [], flagged ?? []), [scored.data, flagged]);
  const ips = [...(flagged ?? []).map((a) => a.src_ip), ...(events.data ?? []).map((e) => e.ip).filter(Boolean)];

  const data = stats.data;
  const share = data?.windows > 0 && Number.isFinite(data.flagged) ? data.flagged / data.windows : null;

  return (
    <div className="sheet">
      <StateNote state={stats.state} what="scoring" hasData={!!data} />
      <Hero title="Flagged" value={data ? num(data.flagged) : "..."}>
        <p className="muted"><span className="share">{percentText(share)}</span> of {data ? num(data.windows) : "..."} windows</p>
        <ul className="stats">
          {["Critical", "High", "Medium", "Normal"].map(name => (
            <li className="tile-stat" key={name}>
              <Icon name={name} />
              <strong>{num(name === "Normal" ? data?.normal : data?.by_severity && (data.by_severity[name.toLowerCase()] ?? 0))}</strong>
              <span>{name}</span>
            </li>
          ))}
        </ul>
      </Hero>
      <section className="panel narrow threat">
        <div className="card-head"><h2>Threat level</h2><span>{num(data?.normal)} normal</span></div>
        <div className="threat-body">
          <Ring value={share} />
          <TypeBreakdown byType={data?.by_type} />
        </div>
      </section>
      <Traffic events={events.data} verdicts={verdicts} />
      <WorldMap ips={ips} verdicts={verdicts} />
      <section className="panel wide feed">
        <h2>Model alerts</h2>
        <StateNote state={alerts.state} what="scoring" hasData={!!flagged}
          empty={flagged?.length === 0 ? "No windows have been flagged." : null} />
        <div className="alerts-grid">
          <div className="scroll-y">
            <AlertList alerts={flagged ?? []} onSelectIp={onSelectIp} />
          </div>
        </div>
      </section>
      <section className="panel narrow feed">
        <h2>Wazuh alerts</h2>
        <StateNote state={wazuh.state} what="log (Loki)" hasData={!!wazuh.data}
          empty={wazuh.data?.length === 0 ? `No Wazuh alerts in the last ${WINDOW_MINUTES} minutes. Wazuh runs only when the lab is started with --soc.` : null} />
        <div className="scroll-y">
          <WazuhList alerts={wazuh.data ?? []} onSelectIp={onSelectIp} />
        </div>
      </section>
      <section className="panel full feed">
        <h2>Live events</h2>
        <StateNote state={scored.state} what="scoring" hasData={!!scored.data} />
        <StateNote state={events.state} what="log (Loki)" hasData={!!events.data}
          empty={events.data?.length === 0 ? `No events in the last ${WINDOW_MINUTES} minutes.` : null} />
        <EventList events={events.data ?? []} verdicts={verdicts} onSelectIp={onSelectIp} />
      </section>
    </div>
  );
}
