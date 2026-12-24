import { useEffect, useState } from "react";
import { MapContainer, TileLayer, CircleMarker, Popup, useMap } from "react-leaflet";
import "leaflet/dist/leaflet.css";
import Verdict from "./components/Verdict";
import { pct } from "./format";
import { locate } from "./geo";
import { NO_RECENT_SCORE, verdictOf } from "./verdicts";

const MAX_MARKERS = 100;
// Colour, size and outline all differ, so colour is not the only signal.
const STYLES = {
  attack: { radius: 9, pathOptions: { color: "#ffffff", fillColor: "#ff2d3a", fillOpacity: 0.9, weight: 2 } },
  normal: { radius: 6, pathOptions: { color: "#65df98", fillOpacity: 0.3, weight: 1 } },
  unscored: { radius: 6, pathOptions: { color: "#bbb", fillOpacity: 0.1, weight: 2, dashArray: "3" } },
};

function MapSize() {
  const map = useMap();
  useEffect(() => {
    const box = map.getContainer();
    const observer = new window.ResizeObserver(() => {
      map.invalidateSize();
      if (!box.clientWidth) return;
      const fitted = map.getZoom() === map.getMinZoom();
      const zoom = Math.log2(box.clientWidth / 256);
      map.setMinZoom(zoom);
      if (fitted && map.getZoom() !== zoom) map.setZoom(zoom, { animate: false });
    });
    observer.observe(box);
    return () => observer.disconnect();
  }, [map]);
  return null;
}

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
    <section className="panel narrow map-card"><h2>Map</h2>
      <div className="map">
        <MapContainer center={[20, 0]} zoom={0} zoomSnap={0} scrollWheelZoom={false}>
          <MapSize />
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
        <span className="dot dot-attack" /> Attack
        <span className="dot dot-normal" /> Normal
        <span className="dot dot-unscored" /> {NO_RECENT_SCORE}<span>Lab addresses are placed near Mumbai</span>
      </p>
    </section>
  );
}
