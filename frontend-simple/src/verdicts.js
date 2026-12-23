// Per IP: the scored window covering its most recent data; an attack wins a tie
// (the 1/5/15 min windows can all end on the same event).
export const NO_RECENT_SCORE = "No recent score";

export function verdicts(...lists) {
  const newest = new Map();
  const key = (a) => [Date.parse(a.last_event || a.window_end) || 0, a.prediction === 1 ? 1 : 0, Date.parse(a.scored_at) || 0];
  const newer = (a, b) => {
    const x = key(a);
    const y = key(b);
    const i = x.findIndex((v, j) => v !== y[j]);
    return i >= 0 && x[i] > y[i];
  };
  for (const alert of lists.flat()) {
    const seen = newest.get(alert.src_ip);
    if (!seen || newer(alert, seen)) newest.set(alert.src_ip, alert);
  }
  return newest;
}

export const verdictOf = (alert) => (!alert ? "unscored" : alert.prediction === 1 ? "attack" : "normal");
