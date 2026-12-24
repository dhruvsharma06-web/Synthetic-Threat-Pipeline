import { apiGet } from "../api";
import { CARD_MS } from "../config";
import { dateTime, num, typeName } from "../format";
import { usePoll } from "../hooks/usePoll";
import { Bars, Labels } from "../components/Charts";
import Facts from "../components/Facts";
import { Hero } from "../components/StatRow";
import StateNote from "../components/StateNote";
import Targets from "../components/Targets";

const LABELS = { normal: "Normal", attack: "Attack", unlabelled: "Unlabelled", 0: "Normal", 1: "Attack", None: "Unlabelled" };
const loadCard = (signal) => apiGet("/data-card", signal);

function Counts({ counts, name = (key) => key, split = false }) {
  if (counts == null) return <p className="note">Not measured.</p>;
  const rows = Object.entries(counts).map(([key, value]) => [name(key), value]);
  if (!rows.length) return <p className="note">None recorded.</p>;
  return split ? <Labels rows={rows} /> : <Bars rows={rows} />;
}

export default function DatasetView() {
  const { data, state } = usePoll(loadCard, CARD_MS);
  const none = data?.status === "no_data_card";
  return (
    <>
      <Hero title="Dataset" value={num(data?.events_labelled)}>Labelled events</Hero>
      <div className="sheet">
        <StateNote state={state} what="scoring" hasData={!!data}
          empty={none ? "No data card yet. Build the dataset, then reload." : null} />
        {data && !none && (
          <>
            <section className="panel">
              <h2>Data card</h2>
              {data.note && <p className="muted">{data.note}</p>}
              <details>
                <summary>All numbers</summary>
                <Facts value={{
                  generated: dateTime(data.generated_at),
                  events_total: data.events_total ?? null,
                  events_labelled: data.events_labelled ?? null,
                  feature_rows: data.feature_rows ?? null,
                  partial_window_rows: data.partial_window_rows ?? null,
                  label_conflicts: data.label_conflicts ?? null,
                  events_by_source_and_label: data.events_by_source_and_label ?? null,
                }} />
              </details>
            </section>
            <section className="panel">
              <h2>Labels</h2>
              <Counts split counts={data.events_by_label} name={(key) => LABELS[key] ?? key} />
            </section>
            <section className="panel">
              <h2>Rows by source</h2>
              <Counts counts={data.events_by_source} />
            </section>
            <section className="panel">
              <h2>Windows</h2>
              <Counts counts={data.feature_rows_by_window} name={(key) => `${key} feature rows`} />
            </section>
            <section className="panel">
              <h2>Attack types</h2>
              <Counts counts={data.attack_events_by_type} name={typeName} />
            </section>
            <section className="panel">
              <h2>Targets</h2>
              <Targets targets={data.targets} />
            </section>
          </>
        )}
      </div>
    </>
  );
}
