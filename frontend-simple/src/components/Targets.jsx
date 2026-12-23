import { num } from "../format";
import Table from "./Table";

// A value without a verdict: good so far, but part of what the target covers had no test data.
const met = (t) => (t?.met === true ? "Met" : t?.met === false ? "Not met" : t?.value == null ? "Not measured" : "Not fully tested");

export default function Targets({ targets }) {
  const entries = Object.entries(targets ?? {});
  if (!entries.length) return <p className="note">Targets not measured.</p>;
  return (
    <Table
      caption="Targets"
      head={["Target", "Goal", "Value", "Result"]}
      rows={entries.map(([name, t]) => [
        name.replace(/_/g, " "),
        t?.op ? `${t.op} ${num(t.target)}` : num(t?.target),
        num(t?.value),
        met(t),
      ])}
    />
  );
}
