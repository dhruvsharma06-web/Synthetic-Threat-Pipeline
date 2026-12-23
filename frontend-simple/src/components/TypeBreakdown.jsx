import { num, typeName } from "../format";

export default function TypeBreakdown({ byType }) {
  const entries = Object.entries(byType ?? {}).sort((a, b) => b[1] - a[1]);
  const max = entries[0]?.[1] || 1;
  return (
    <aside className="breakdown">
      <h3>By attack type</h3>
      {entries.length === 0 && <p className="note">No typed attacks.</p>}
      <ul className="bars">
        {entries.map(([type, n]) => (
          <li key={type}>
            <span>{typeName(type)}</span>
            <span className="figure">{num(n)}</span>
            <span className="bar" aria-hidden="true"><span style={{ width: `${(n / max) * 100}%` }} /></span>
          </li>
        ))}
      </ul>
    </aside>
  );
}
