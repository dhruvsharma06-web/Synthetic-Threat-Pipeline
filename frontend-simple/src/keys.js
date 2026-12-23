// Loki entries have no id: time + job + line identifies one, with a counter for exact repeats.
// Keys do not depend on list position, so rows (and keyboard focus) survive refreshes.
export function withKeys(entries) {
  const seen = new Map();
  return entries.map((entry) => {
    const base = `${entry.ts}|${entry.job}|${entry.line}`;
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    return [`${base}|${n}`, entry];
  });
}
