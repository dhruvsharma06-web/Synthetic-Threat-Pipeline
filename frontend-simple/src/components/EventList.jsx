import { lokiDate } from "../format";
import { withKeys } from "../keys";
import IpButton from "./IpButton";
import Verdict from "./Verdict";

export default function EventList({ events, verdicts, onSelectIp }) {
  return (
    <ul className="rows scroll-y">
      {withKeys(events).map(([key, e]) => (
        <li key={key} className="row">
          <span className="muted">{lokiDate(e.ts).toLocaleTimeString()}</span>
          <span className="job">{e.job}</span>
          <IpButton ip={e.ip} onSelect={onSelectIp} />
          {e.ip && <Verdict alert={verdicts.get(e.ip)} />}
          <span className="grow message" title={e.message}>{e.message}</span>
        </li>
      ))}
    </ul>
  );
}
