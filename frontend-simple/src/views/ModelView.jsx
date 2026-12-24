import { apiGet } from "../api";
import { CARD_MS } from "../config";
import { dateTime, num, text, typeName, plain } from "../format";
import { Bars, Ring } from "../components/Charts";
import { usePoll } from "../hooks/usePoll";
import { Confusion, PerClass } from "../components/ClassTables";
import Facts from "../components/Facts";
import { Hero } from "../components/StatRow";
import StateNote from "../components/StateNote";
import Table from "../components/Table";
import Targets from "../components/Targets";

const METRICS = [
  ["precision", "Precision"], ["recall", "Recall"], ["f1", "F1"], ["fpr", "FPR"], ["roc_auc", "ROC AUC"],
  ["pr_auc", "PR AUC"], ["cv_f1", "CV F1"], ["support_pos", "Attack support"], ["support_total", "Support"],
];
const STATUS = { trained: "Trained", insufficient_labelled_data: "Insufficient labelled data" };

const loadCard = (signal) => apiGet("/model", signal);

function Card({ card }) {
  const results = Object.entries(card.results ?? {});
  const top = Object.entries(card.explainability?.top_features ?? {});
  const typeModel = card.attack_type_model;
  const leak = card.leak_warning;
  const best = card.best_model ?? card.shipped_model;
  const metrics = card.results?.[best];
  return (
    <>
      <section className="panel narrow">
        <h2>Model card</h2>
        {card.status === "insufficient_labelled_data" && (
          <p className="warning">
            <strong>This is an anomaly detector, not a trained classifier.</strong> There is not enough labelled
            data, so no accuracy has been measured.
          </p>
        )}
        {leak && <div className="warning"><strong>Leak warning:</strong> {leak === true ? "possible data leakage." : <Facts value={leak} />}</div>}
        {card.note && <p className="muted">{card.note}</p>}
      </section>

      {["Recall", "Precision", "F1"].map(label => (
        <section className={label === "F1" ? "panel third right" : "panel third"} key={label}>
          <h2>{label}</h2>
          <Ring value={metrics?.[label.toLowerCase()]} />
        </section>
      ))}

      <section className="panel wide">
        <div className="card-head"><h2>Results</h2><span>Models compared · F1</span></div>
        <Bars rows={results.map(([name, m]) => [plain(name), m?.f1])} percent best={plain(best)} />
      </section>
      <section className="panel matrix narrow">
        <h2>Errors</h2>
        <Confusion title={text(best)} matrix={metrics?.confusion} />
      </section>
      <section className="panel">
        <div className="card-head"><h2>Attack-type model</h2><span>Attack types · F1</span></div>
        <Bars icons rows={Object.entries(typeModel?.per_class ?? {}).map(([k, m]) => [typeName(k), m?.f1, k])} percent />
      </section>
      <section className="panel right">
        <h2>Top features</h2>
        <Bars rows={top.map(([name, n]) => [plain(name), n])} />
      </section>

      <section className="panel full">
        <h2>Targets</h2>
        <Targets targets={card.targets} />
      </section>

      <details className="panel full">
        <summary>All numbers</summary>
        <Facts value={{
          status: STATUS[card.status] ?? text(card.status),
          version: text(card.model_version),
          trained: dateTime(card.trained_at),
          "best model": text(card.best_model ?? card.shipped_model),
          threshold: num(card.threshold),
          "beats rules baseline": card.beats_rules_baseline ?? null,
          "beats v1 baseline": card.beats_v1_baseline ?? null,
        }} />
        {results.length === 0 ? <p className="note">Metrics not measured.</p> : (
          <>
            <Table
              caption="Baselines and models"
              head={["Model", ...METRICS.map(([, label]) => label)]}
              rows={results.map(([name, m]) => [
                name === card.best_model ? `${name} (best)` : name,
                ...METRICS.map(([key]) => num(key === "cv_f1" ? m?.cv_f1 ?? m?.cv_f1_timeseries : m?.[key])),
              ])}
            />
            {results.map(([name, m]) => (
              <div key={name}>
                <PerClass title={name} perClass={m?.per_class} />
                <Confusion title={name} matrix={m?.confusion} />
              </div>
            ))}
          </>
        )}
        {card.split && (
          <Facts value={{
            "attack runs tested": num(card.split.test_attack_runs),
            "normal runs tested": num(card.split.test_normal_runs),
            "test runs unseen in training": card.split.run_disjoint ?? null,
          }} />
        )}
        <h3>Attack type metrics</h3>
        {!typeModel ? <p className="note">Not measured.</p> : (
          <>
            <Facts value={{ status: text(typeModel.status), "macro F1": num(typeModel.macro_f1),
              "never learned": typeModel.untrained_types?.join(", ") || "none",
              "never tested": typeModel.untested_types?.join(", ") || "none" }} />
            <PerClass title="Attack types" perClass={typeModel.per_class} />
            <Confusion title="Attack types" matrix={typeModel.confusion} labels={typeModel.labels} />
          </>
        )}
        <h3>Cross-source result</h3>
        <Facts value={card.cross_source ?? null} />
        {top.length === 0 ? <p className="note">Not measured.</p> : (
          <Table caption={`Importance (${text(card.explainability?.method)})`} head={["Feature", "Importance"]}
            rows={top.map(([name, v]) => [name, num(v)])} />
        )}
      </details>
    </>
  );
}

export default function ModelView() {
  const { data, state } = usePoll(loadCard, CARD_MS);
  const none = data && (!data.status || data.status.startsWith("no"));
  const best = data?.best_model ?? data?.shipped_model;
  return (
    <div className="sheet">
      <StateNote state={state} what="scoring" hasData={!!data}
        empty={none ? "No model card yet. Train a model, then reload." : null} />
      <Hero title="Model" value={state === "loading" && !data ? "..." : text(plain(best))} />
      {data && !none && <Card card={data} />}
    </div>
  );
}
