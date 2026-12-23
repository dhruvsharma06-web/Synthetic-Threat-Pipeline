import { API_KEY, API_URL, LOKI_URL, LOG_LIMIT } from "./config";

async function getJson(url, signal, headers) {
  const res = await fetch(url, { signal, headers });
  if (!res.ok) throw Object.assign(new Error(`HTTP ${res.status}`), { status: res.status });
  return res.json();
}

export const apiGet = (path, signal) =>
  getJson(`${API_URL}${path}`, signal, API_KEY ? { "X-API-Key": API_KEY } : undefined);

// Newest entries first, flattened across streams.
export async function lokiEntries(query, minutes, signal, limit = LOG_LIMIT) {
  const end = BigInt(Date.now()) * 1000000n;
  const start = end - BigInt(minutes) * 60000000000n;
  const params = new URLSearchParams({ query, limit, start, end, direction: "backward" });
  const body = await getJson(`${LOKI_URL}/loki/api/v1/query_range?${params}`, signal);
  return (body?.data?.result ?? [])
    .flatMap((s) => (s.values ?? []).map(([ts, line]) => ({ ts, line, job: s.stream?.job || "unknown" })))
    .sort((a, b) => b.ts.localeCompare(a.ts));
}
