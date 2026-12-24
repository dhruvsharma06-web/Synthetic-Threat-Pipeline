import { useEffect, useState } from "react";

export const VIEWS = { live: "Live", model: "Model", dataset: "Dataset" };

const current = () => {
  const name = window.location.hash.replace(/^#\/?/, "");
  return name in VIEWS ? name : "live";
};

export function useHashView() {
  const [view, setView] = useState(current);
  useEffect(() => {
    const onChange = () => {
      setView(current());
      window.scrollTo(0, 0);
    };
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return view;
}
