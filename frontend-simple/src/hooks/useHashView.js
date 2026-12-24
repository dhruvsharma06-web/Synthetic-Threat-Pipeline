import { useEffect, useState } from "react";
import { DEMO } from "../config";

const dashboardViews = { live: "Live", model: "Model", dataset: "Dataset" };
export const VIEWS = DEMO ? { home: "Home", ...dashboardViews } : dashboardViews;
const defaultView = DEMO ? "home" : "live";

const current = () => {
  const name = window.location.hash.replace(/^#\/?/, "");
  return Object.hasOwn(VIEWS, name) ? name : defaultView;
};

export function useHashView() {
  const [view, setView] = useState(current);
  useEffect(() => {
    const onChange = () => {
      setView(current());
      if (DEMO) window.scrollTo(0, 0);
    };
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return view;
}
