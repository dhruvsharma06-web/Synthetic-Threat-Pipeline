import { useEffect, useRef, useState } from "react";

const TIMEOUT_MS = 8000;

// Runs load(signal) every `interval` ms. The next run is only scheduled once the last
// one has settled (no overlap), and nothing runs while the tab is hidden.
// state: loading | ok | unauthorized | offline | error. Old data is kept on failure.
export function usePoll(load, interval) {
  const [result, setResult] = useState({ data: null, state: "loading" });
  const loadRef = useRef(load);
  useEffect(() => {
    loadRef.current = load;
  });

  useEffect(() => {
    let stopped = false;
    let running = false;
    let timer;
    let controller;
    let last = "";

    async function tick() {
      clearTimeout(timer);
      if (stopped || running || document.hidden) return;
      running = true;
      const started = Date.now();
      controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), TIMEOUT_MS);
      let next;
      try {
        next = { data: await loadRef.current(controller.signal), state: "ok" };
      } catch (err) {
        const state = err.status === 401 || err.status === 403 ? "unauthorized" : err.status ? "error" : "offline";
        next = { state };
      }
      clearTimeout(timeout);
      running = false;
      if (stopped) return;
      // Skip the re-render when nothing changed.
      const fingerprint = JSON.stringify(next);
      if (fingerprint !== last) {
        last = fingerprint;
        setResult((prev) => ({ data: next.data ?? prev.data, state: next.state }));
      }
      timer = setTimeout(tick, Math.max(0, interval - (Date.now() - started)));
    }

    document.addEventListener("visibilitychange", tick);
    tick();
    return () => {
      stopped = true;
      clearTimeout(timer);
      controller?.abort();
      document.removeEventListener("visibilitychange", tick);
    };
  }, [interval]);

  return result;
}
