import { useCallback, useState } from "react";
import { apiGet } from "./api";
import { DEMO, FAST_MS } from "./config";
import { useHashView } from "./hooks/useHashView";
import { usePoll } from "./hooks/usePoll";
import AlertToast from "./components/AlertToast";
import Header from "./components/Header";
import AttackerProfile from "./AttackerProfile";
import DatasetView from "./views/DatasetView";
import LiveView from "./views/LiveView";
import ModelView from "./views/ModelView";

const loadAlerts = async (signal) => (await apiGet("/alerts?limit=50", signal)).alerts ?? [];
const loadStats = (signal) => apiGet("/stats", signal);

export default function App() {
  const view = useHashView();
  const alerts = usePoll(loadAlerts, FAST_MS);
  const stats = usePoll(loadStats, FAST_MS);
  const [selectedIp, setSelectedIp] = useState(null);
  const closeProfile = useCallback(() => setSelectedIp(null), []);

  return (
    <>
      <div className="arcs" aria-hidden="true" />
      <Header view={view} apiState={alerts.state} />
      {DEMO && (
        <p className="demo-note">
          Demo. Sample alerts, real model scores from our lab bots. <a href="https://github.com/dhruvsharma06-web/Synthetic-Threat-Pipeline/tree/v2-pipeline">Source code</a>
        </p>
      )}
      <main>
        {view === "live" && <LiveView alerts={alerts} stats={stats} onSelectIp={setSelectedIp} />}
        {view === "model" && <ModelView />}
        {view === "dataset" && <DatasetView />}
      </main>
      <AlertToast alerts={alerts.data} />
      {selectedIp && <AttackerProfile ip={selectedIp} onClose={closeProfile} />}
    </>
  );
}
