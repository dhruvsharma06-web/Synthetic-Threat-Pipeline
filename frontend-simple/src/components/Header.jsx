import { DEMO } from "../config";
import Icon from "./Icon";
import { VIEWS } from "../hooks/useHashView";

const API_TEXT = { loading: "connecting", ok: "online", offline: "offline", unauthorized: "unauthorized", error: "error" };

export default function Header({ view, apiState }) {
  return (
    <header className="header">
      <h1>Honeynet SOC</h1>
      <nav aria-label="Views">
        {Object.entries(VIEWS).map(([id, label]) => (
          <a key={id} href={`#/${id}`} aria-current={view === id ? "page" : undefined}
            onClick={() => {
              if (!DEMO || view === id) setTimeout(() => window.scrollTo(0, 0));
            }}><Icon name={id} />{label}</a>
        ))}
      </nav>
      <span className={`api-state ${apiState === "ok" || apiState === "loading" ? "" : "api-bad"}`}>
        {DEMO ? "Demo data" : `Scoring API: ${API_TEXT[apiState]}`}
      </span>
    </header>
  );
}
