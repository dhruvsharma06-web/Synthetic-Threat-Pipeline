import { isPrivate } from "./ip";

const HOME = [19.076, 72.8777]; // private addresses are drawn around this point
const cache = new Map();

function privateLocation(ip) {
  // Stable per IP: derived from the address, not random.
  const h = ip.split(".").reduce((acc, o) => (acc * 31 + Number(o)) >>> 0, 7);
  const angle = ((h % 360) * Math.PI) / 180;
  const radius = 1 + ((h >>> 9) % 500) / 100;
  return {
    lat: HOME[0] + Math.sin(angle) * radius,
    lon: HOME[1] + Math.cos(angle) * radius,
    place: "Private network (position is illustrative)",
  };
}

async function publicLocation(ip) {
  // The free endpoint is http only; an https page would block it as mixed content.
  if (window.location.protocol === "https:") return null;
  try {
    const res = await fetch(`http://ip-api.com/json/${ip}`);
    const d = await res.json();
    if (d.status === "success") return { lat: d.lat, lon: d.lon, place: `${d.city}, ${d.country}` };
    return null;
  } catch {
    // Offline or rate limited: forget after a minute so it can be retried.
    setTimeout(() => cache.delete(ip), 60000);
    return null;
  }
}

export function locate(ip) {
  if (!cache.has(ip)) cache.set(ip, isPrivate(ip) ? Promise.resolve(privateLocation(ip)) : publicLocation(ip));
  return cache.get(ip);
}
