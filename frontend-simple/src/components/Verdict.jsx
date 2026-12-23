import { alertTitle } from "../format";
import { NO_RECENT_SCORE, verdictOf } from "../verdicts";

export default function Verdict({ alert }) {
  const verdict = verdictOf(alert);
  if (verdict === "attack") return <span className="tag tag-attack">Attack: {alertTitle(alert)}</span>;
  if (verdict === "normal") return <span className="tag tag-normal">Normal</span>;
  return <span className="tag">{NO_RECENT_SCORE}</span>;
}
