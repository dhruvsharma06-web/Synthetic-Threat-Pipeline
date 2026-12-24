import Icon from "./Icon";
import { alertTitle, pct, time } from "../format";
import IpButton from "./IpButton";

export default function AlertList({ alerts, onSelectIp }) {
  return (
    <ul className="rows">
      {alerts.map((a) => (
        <li key={`${a.src_ip}|${a.window}|${a.window_end}`} className={`row alert sev-${a.severity}`}>
          <span className="tile"><Icon name={a.attack_type} /></span>
          <span className="grow">
            <strong>{alertTitle(a)}</strong> <span className="severity">{a.severity}</span>
            <span className="muted">
              {onSelectIp ? <IpButton ip={a.src_ip} onSelect={onSelectIp} /> : a.src_ip}
              {" / "}{a.window} window, {a.events} events
            </span>
          </span>
          <span className="confidence">
            <strong>{pct(a.confidence)}</strong>
            {typeof a.confidence === "number" && " confidence"}
            <time dateTime={a.last_event ?? a.window_end}>{time(a.last_event ?? a.window_end)}</time>
          </span>
        </li>
      ))}
    </ul>
  );
}
