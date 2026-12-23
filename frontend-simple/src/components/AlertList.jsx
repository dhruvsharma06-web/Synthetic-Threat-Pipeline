import { alertTitle, pct, time } from "../format";
import IpButton from "./IpButton";

export default function AlertList({ alerts, onSelectIp }) {
  return (
    <ul className="rows">
      {alerts.map((a) => (
        <li key={`${a.src_ip}|${a.window}|${a.window_end}`} className={`row alert sev-${a.severity}`}>
          <span className="severity">{a.severity}</span>
          <span className="grow">
            {alertTitle(a)} from <IpButton ip={a.src_ip} onSelect={onSelectIp} />, {pct(a.confidence)}
            {typeof a.confidence === "number" ? " confidence" : ""}
          </span>
          <span className="muted">
            {a.window} window, {a.events} events, <time dateTime={a.window_end}>{time(a.window_end)}</time>
          </span>
        </li>
      ))}
    </ul>
  );
}
