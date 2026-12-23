import { num } from "../format";

// Renders any JSON value; used for card sections whose shape the contract leaves open.
export default function Facts({ value }) {
  if (Array.isArray(value)) value = value.map((v) => (typeof v === "object" ? JSON.stringify(v) : num(v))).join(", ");
  if (typeof value === "boolean") return value ? "yes" : "no";
  if (value === null || typeof value !== "object") return num(value);
  return (
    <dl className="facts">
      {Object.entries(value).map(([k, v]) => (
        <div key={k}>
          <dt>{k.replace(/_/g, " ")}</dt>
          <dd><Facts value={v} /></dd>
        </div>
      ))}
    </dl>
  );
}
