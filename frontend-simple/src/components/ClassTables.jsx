import { num, typeName } from "../format";
import Table from "./Table";

const CLASS_NAMES = { 0: "Normal", 1: "Attack", normal: "Normal", attack: "Attack" };
const className_ = (c) => CLASS_NAMES[c] ?? typeName(c);

export function PerClass({ title, perClass }) {
  const entries = Object.entries(perClass ?? {});
  if (!entries.length) return <p className="note">{title}: per-class numbers not measured.</p>;
  const cols = [...new Set(entries.flatMap(([, v]) => Object.keys(v ?? {})))];
  return (
    <Table
      caption={`${title}: per class`}
      head={["Class", ...cols]}
      rows={entries.map(([c, v]) => [className_(c), ...cols.map((k) => num(v?.[k]))])}
    />
  );
}

export function Confusion({ title, matrix, labels }) {
  if (!Array.isArray(matrix) || !matrix.length) return <p className="note">{title}: confusion matrix not measured.</p>;
  const names = matrix.map((_, i) => className_(labels?.[i] ?? i));
  return (
    <Table
      caption={`${title}: confusion matrix (rows actual, columns predicted)`}
      head={["Actual", ...names]}
      rows={matrix.map((row, i) => [names[i], ...row.map(num)])}
    />
  );
}
