import { lokiDate } from "../format";
import { withKeys } from "../keys";
import IpButton from "./IpButton";
import Verdict from "./Verdict";

export default function EventList({ events, verdicts, onSelectIp }) {
  return (
    <ul className="rows scroll-y">
      {withKeys(events).map(([key, e]) => (
        <li key={key} className="row">
          <span className="grow">
            <IpButton ip={e.ip} onSelect={onSelectIp} /> <small className="job">{e.job}</small>
            <span className="message" title={e.message}>{e.message}</span>
          </span>
          <span className="confidence">
            {e.ip && <Verdict alert={verdicts.get(e.ip)} />}
            <time>{lokiDate(e.ts).toLocaleTimeString()}</time>
          </span>
        </li>
      ))}
    </ul>
  );
}
