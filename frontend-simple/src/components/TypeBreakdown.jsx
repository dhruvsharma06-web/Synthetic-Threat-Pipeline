import { typeName } from "../format";
import { Bars } from "./Charts";

export default function TypeBreakdown({ byType }) {
  const rows = Object.entries(byType ?? {}).sort((a, b) => b[1] - a[1]);
  return (
    <section className="panel types">
      <h2>Attack types</h2>
      {byType && !rows.length ? <p className="note">No typed attacks.</p> :
        <Bars icons rows={rows.map(([key, n]) => [typeName(key), n, key])} />}
    </section>
  );
}
