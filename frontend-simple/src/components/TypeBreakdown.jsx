import { num, typeName } from "../format";
import Icon from "./Icon";

export default function TypeBreakdown({ byType }) {
  const rows = Object.entries(byType ?? {}).sort((a, b) => b[1] - a[1]);
  if (!rows.length) return <p className="note">{byType ? "No typed attacks." : "not measured"}</p>;
  return (
    <ul className="types">
      {rows.map(([key, n]) => (
        <li key={key}><Icon name={key} /><span>{typeName(key)}</span><b>{num(n)}</b></li>
      ))}
    </ul>
  );
}
