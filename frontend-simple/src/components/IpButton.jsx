export default function IpButton({ ip, onSelect }) {
  if (!ip) return <span className="muted ip">no IP</span>;
  return (
    <button type="button" className="ip ip-button" onClick={() => onSelect(ip)} aria-label={`Open profile for ${ip}`}>
      {ip}
    </button>
  );
}
