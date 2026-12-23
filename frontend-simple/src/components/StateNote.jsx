const MESSAGES = {
  loading: (what) => `Loading ${what}...`,
  offline: (what) => `Cannot reach the ${what} service. It may be offline; retrying.`,
  unauthorized: () => "Not authorized (401). Set VITE_API_READ_KEY to the API read key and rebuild.",
  error: (what) => `The ${what} service returned an error; retrying.`,
};

// Message for a non-ok poll state; `empty` is shown when the call worked but has nothing.
export default function StateNote({ state, what, empty, hasData }) {
  if (state === "ok") return empty ? <p className="note">{empty}</p> : null;
  return (
    <p className={`note note-${state}`} role="status">
      {MESSAGES[state](what)}
      {hasData && state !== "loading" ? " Showing the last data received." : ""}
    </p>
  );
}
