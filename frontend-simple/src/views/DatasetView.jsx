import { apiGet } from "../api";
import { CARD_MS } from "../config";
import { dateTime, num, typeName } from "../format";
import { usePoll } from "../hooks/usePoll";
import Facts from "../components/Facts";
import { Hero } from "../components/StatRow";
import StateNote from "../components/StateNote";
import Table from "../components/Table";
import Targets from "../components/Targets";

const LABELS = { normal: "Normal", attack: "Attack", unlabelled: "Unlabelled", 0: "Normal", 1: "Attack", None: "Unlabelled" };
const loadCard = (signal) => apiGet("/data-card", signal);

function Counts({ title, column, counts, unit, name = (k) => k }) {
  const entries = Object.entries(counts ?? {});
  return (
    <section className="panel">
      <h2>{title}</h2>
      {counts === undefined || counts === null ? <p className="note">Not measured.</p>
        : entries.length === 0 ? <p className="note">None recorded.</p>
          : <Table caption={title} head={[column, unit]} rows={entries.map(([k, v]) => [name(k), num(v)])} />}
    </section>
  );
}

export default function DatasetView() {
  const { data, state } = usePoll(loadCard, CARD_MS);
  const none = data?.status === "no_data_card";
  return (
    <>
      <Hero title="Dataset" items={[
        ["Labelled events", num(data?.events_labelled)], ["Total events", num(data?.events_total)],
        ["Feature rows", num(data?.feature_rows)],
      ]} />
      <div className="sheet">
        <StateNote state={state} what="scoring" hasData={!!data}
          empty={none ? "No data card yet. Build the dataset, then reload." : null} />
        {data && !none && (
          <>
            <section className="panel">
              <h2>Data card</h2>
              <Facts value={{
                generated: dateTime(data.generated_at),
                "events total": data.events_total ?? null,
                "events labelled": data.events_labelled ?? null,
                "feature rows": data.feature_rows ?? null,
              }} />
              {data.note && <p className="muted">{data.note}</p>}
            </section>
            <div className="card-grid">
              <Counts title="Rows by source" column="Source" unit="Events" counts={data.events_by_source} />
              <Counts title="Rows by label" column="Label" unit="Events" counts={data.events_by_label} name={(k) => LABELS[k] ?? k} />
              <Counts title="Rows by attack type" column="Attack type" unit="Events" counts={data.attack_events_by_type} name={typeName} />
              <Counts title="Rows by window" column="Window" unit="Feature rows" counts={data.feature_rows_by_window} />
            </div>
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
