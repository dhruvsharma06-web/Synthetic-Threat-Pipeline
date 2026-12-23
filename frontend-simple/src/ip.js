const OCTET = "(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
const IPV4 = new RegExp(`^${OCTET}(\\.${OCTET}){3}$`);

// IPs end up inside LogQL strings, so nothing but a strict dotted quad gets through.
export const isIPv4 = (value) => typeof value === "string" && IPV4.test(value);

// RFC1918, loopback, link-local, CGNAT, "this network", multicast and reserved: never sent out.
export function isPrivate(ip) {
  const [a, b] = ip.split(".").map(Number);
  return (
    a === 10 || a === 127 || a === 0 || a >= 224 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}
