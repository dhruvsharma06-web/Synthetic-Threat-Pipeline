import { useMemo } from "react";
import { apiGet, lokiEntries } from "../api";
import { ALL_JOBS, EVENTS_MS, WINDOW_MINUTES } from "../config";
import { usePoll } from "../hooks/usePoll";
import { parseEntry } from "../logs";
import { verdicts as buildVerdicts } from "../verdicts";
import AlertList from "../components/AlertList";
import EventList from "../components/EventList";
import StateNote from "../components/StateNote";
import StatRow from "../components/StatRow";
import TypeBreakdown from "../components/TypeBreakdown";
import WorldMap from "../WorldMap";

const loadEvents = async (signal) => (await lokiEntries(ALL_JOBS, WINDOW_MINUTES, signal)).map(parseEntry);
const loadScored = async (signal) => (await apiGet("/alerts?limit=500&include_normal=true", signal)).alerts ?? [];

export default function LiveView({ alerts, stats, onSelectIp }) {
  const events = usePoll(loadEvents, EVENTS_MS);
  const scored = usePoll(loadScored, EVENTS_MS);
  const flagged = alerts.data;
  const verdicts = useMemo(() => buildVerdicts(scored.data ?? [], flagged ?? []), [scored.data, flagged]);
  const ips = [...(flagged ?? []).map((a) => a.src_ip), ...(events.data ?? []).map((e) => e.ip).filter(Boolean)];

  return (
    <>
      <StatRow stats={stats.data} statsState={stats.state} eventCount={events.data ? events.data.length : null} />
      <div className="sheet">
        <WorldMap ips={ips} verdicts={verdicts} />

        <section className="panel">
          <h2>Model alerts</h2>
          <StateNote state={alerts.state} what="scoring" hasData={!!flagged}
            empty={flagged?.length === 0 ? "No windows have been flagged." : null} />
          <div className="alerts-grid">
            <div className="scroll-y">
              <AlertList alerts={flagged ?? []} onSelectIp={onSelectIp} />
            </div>
            <TypeBreakdown byType={stats.data?.by_type} />
          </div>
        </section>

        <section className="panel">
          <h2>Live events</h2>
          <StateNote state={events.state} what="log (Loki)" hasData={!!events.data}
            empty={events.data?.length === 0 ? `No events in the last ${WINDOW_MINUTES} minutes.` : null} />
          <EventList events={events.data ?? []} verdicts={verdicts} onSelectIp={onSelectIp} />
        </section>
      </div>
    </>
  );
}
