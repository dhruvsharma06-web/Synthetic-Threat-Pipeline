import { useEffect, useState } from "react";
import { MapContainer, TileLayer, CircleMarker, Popup } from "react-leaflet";
import "leaflet/dist/leaflet.css";
import Verdict from "./components/Verdict";
import { pct } from "./format";
import { locate } from "./geo";
import { NO_RECENT_SCORE, verdictOf } from "./verdicts";

const MAX_MARKERS = 100;
// Colour, size and outline all differ, so colour is not the only signal.
const STYLES = {
  attack: { radius: 9, pathOptions: { color: "#ffffff", fillColor: "#c0202f", fillOpacity: 0.9, weight: 2 } },
  normal: { radius: 6, pathOptions: { color: "#15743a", fillOpacity: 0.3, weight: 1 } },
  unscored: { radius: 6, pathOptions: { color: "#52607a", fillOpacity: 0.1, weight: 2, dashArray: "3" } },
};

export default function WorldMap({ ips, verdicts }) {
  const [places, setPlaces] = useState({});
  const key = [...new Set(ips)].slice(0, MAX_MARKERS).sort().join(",");

  useEffect(() => {
    let active = true;
    for (const ip of key ? key.split(",") : []) {
      locate(ip).then((place) => {
        if (active && place) setPlaces((prev) => (prev[ip] === place ? prev : { ...prev, [ip]: place }));
      });
    }
    return () => {
      active = false;
    };
  }, [key]);

  return (
    <section aria-label="Source map">
      <div className="map">
        <MapContainer center={[20, 30]} zoom={2} scrollWheelZoom={false}>
          <TileLayer
            attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
            url="https://tile.openstreetmap.org/{z}/{x}/{y}.png"
          />
          {(key ? key.split(",") : []).filter((ip) => places[ip]).map((ip) => {
            const alert = verdicts.get(ip);
            const verdict = verdictOf(alert);
            const style = STYLES[verdict];
            return (
              // key includes the verdict: react-leaflet does not restyle dashArray in place.
              <CircleMarker key={`${ip}|${verdict}`} center={[places[ip].lat, places[ip].lon]} {...style}>
                <Popup>
                  <strong>{ip}</strong><br />
                  {places[ip].place}<br />
                  <Verdict alert={alert} />
                  {verdict === "attack" && <><br />Confidence: {pct(alert.confidence)}</>}
                </Popup>
              </CircleMarker>
            );
          })}
        </MapContainer>
      </div>
      <p className="legend">
        <span className="dot dot-attack" /> Attack (large, solid)
        <span className="dot dot-normal" /> Normal (small)
        <span className="dot dot-unscored" /> {NO_RECENT_SCORE} (dashed). Private (lab) addresses have no real place and are drawn around Mumbai.
      </p>
    </section>
  );
}
