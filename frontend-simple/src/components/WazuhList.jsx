import Icon from "./Icon";
import IpButton from "./IpButton";
import { lokiDate } from "../format";
import { wazuhSeverity } from "../wazuh";

const ICONS = {
  100005: "ssh_brute", 100006: "ssh_brute", 100011: "ssh_brute", 100012: "ssh_brute",
  100013: "ssh_postlogin", 100014: "ssh_postlogin", 100015: "ssh_postlogin", 100016: "ssh_postlogin",
  11403: "ftp_brute", 11451: "ftp_brute",
  100020: "ftp_upload", 100021: "ftp_upload",
  100030: "sqli", 100031: "xss", 100032: "traversal", 100033: "cmdi",
  31101: "dirscan", 31151: "dirscan",
};

export default function WazuhList({ alerts, onSelectIp }) {
  return (
    <ul className="rows">
      {alerts.map((a) => (
        <li key={`${a.ip}|${a.id}`} className={`row alert sev-${wazuhSeverity(a.level)}`}>
          <span className="tile"><Icon name={ICONS[a.id]} /></span>
          <span className="grow">
            <strong>{a.title}</strong>
            <span className="muted">
              {onSelectIp ? <IpButton ip={a.ip} onSelect={onSelectIp} /> : a.ip}
            </span>
          </span>
          <span className="confidence">
            <span className="severity">Level {a.level}</span>
            {a.count > 1 && <span className="muted">{a.count} times</span>}
            <time>{lokiDate(a.ts).toLocaleTimeString()}</time>
          </span>
          {onSelectIp && <span aria-hidden="true" className="chevron">&rsaquo;</span>}
        </li>
      ))}
    </ul>
  );
}
