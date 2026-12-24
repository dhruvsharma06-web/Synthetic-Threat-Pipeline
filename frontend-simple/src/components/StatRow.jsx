export function Hero({ title, value, children }) {
  return (
    <section className="hero">
      <h2>{title}</h2>
      <strong className={title === "Model" || value === "not measured" ? "word" : ""}>{value}</strong>
      {children}
    </section>
  );
}
