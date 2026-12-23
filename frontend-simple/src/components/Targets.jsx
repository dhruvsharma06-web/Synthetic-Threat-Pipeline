import { num } from "../format";
import Table from "./Table";

const met = (v) => (v === true ? "Met" : v === false ? "Not met" : "Not measured");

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
        met(t?.met),
      ])}
    />
  );
}
