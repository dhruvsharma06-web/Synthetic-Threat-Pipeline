const paths = {
  Critical: "M12 3 2 21h20zM12 10v4m0 3h.1",
  High: "M5 12l7-7 7 7M5 19l7-7 7 7",
  Medium: "M5 15l7-7 7 7",
  Normal: "M12 2 3 6v6q0 6 9 10 9-4 9-10V6zM8 12l3 3 5-6",
  home: "M3 10l9-8 9 8v11h-6v-8H9v8H3z",
  live: "M2 12h5l3-8 4 16 3-8h5",
  model: "M12 2 2 7l10 5 10-5zM2 12l10 5 10-5M2 17l10 5 10-5",
  dataset: "M4 6a8 3 0 1 0 16 0 8 3 0 1 0-16 0v12a8 3 0 0 0 16 0V6M4 12a8 3 0 0 0 16 0",
  ssh_brute: "M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3",
  ssh_postlogin: "M3 5h18v14H3zM7 9l3 3-3 3m6 0h4",
  ftp_brute: "M3 6h7l2 3h9v11H3zM12 12v2m0 3h.1",
  ftp_upload: "M4 15v5h16v-5M12 15V3m-5 5 5-5 5 5",
  sqli: "M4 6a8 3 0 1 0 16 0 8 3 0 1 0-16 0v12q0 3 8 3M20 6v4m-3 4 5 6m0-6-5 6",
  xss: "M7 7l-5 5 5 5M17 7l5 5-5 5M14 4l-4 16",
  dirscan: "M3 18V5h7l2 3h9v3M17 16a4 4 0 1 1-8 0 4 4 0 1 1 8 0m-1 3 4 3",
  traversal: "M5 19V5m-3 3 3-3 3 3m5 11V9h8m-3-3 3 3-3 3",
  cmdi: "M4 6l6 6-6 6m9 0h7",
};

export default function Icon({ name }) {
  return (
    <svg aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none"
      stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <path d={paths[name] ?? "M12 3 2 21h20zM12 10v4m0 3h.1"} />
    </svg>
  );
}
