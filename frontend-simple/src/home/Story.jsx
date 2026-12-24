import { useEffect, useRef } from "react";
import AlertList from "../components/AlertList";
import { num } from "../format";

export function Metric({ value, label }) {
  const digits = useRef(null);
  useEffect(() => {
    const node = digits.current;
    const seconds = typeof value === "string";
    const end = parseFloat(value);
    if (!Number.isFinite(end) || !window.IntersectionObserver) return;
    let frame;
    const observer = new window.IntersectionObserver(([entry]) => {
      if (!entry.isIntersecting) return;
      observer.disconnect();
      const start = window.performance.now();
      function tick(now) {
        const t = node.closest(".running") ? Math.min(1, (now - start) / 950) : 1;
        const n = end * (1 - (1 - t) ** 3);
        node.textContent = seconds ? n.toFixed(1) + " s" : num(Math.round(n));
        if (t < 1) frame = window.requestAnimationFrame(tick);
      }
      if (node.closest(".running")) frame = window.requestAnimationFrame(tick);
    });
    observer.observe(node);
    return () => {
      observer.disconnect();
      window.cancelAnimationFrame(frame);
    };
  }, [value]);
  return <dd><span className="sr">{label}</span><span ref={digits} aria-hidden="true">{label}</span></dd>;
}

function mount(host, duration) {
  const home = host.closest(".home");
  const timer = home.querySelector(".timer [aria-hidden]");
  const acts = [...home.querySelectorAll(".act")];
  const canvas = document.createElement("canvas");
  canvas.setAttribute("aria-hidden", "true");
  const stops = [0, 1, 2, 3, 3.6, 4];
  const animations = new Set();
  const fine = window.matchMedia("(pointer: fine)");
  let scene, frame, bounds, previous, progress, visibility, layout, reveals;
  let closed = false;
  let visible = true;

  function measure() {
    bounds = acts.map(node => node.getBoundingClientRect().top + window.scrollY);
    bounds.unshift(0);
    bounds.push(bounds[3] + Math.max(1, acts[2].offsetHeight - acts[2].firstElementChild.offsetHeight));
    bounds.push(bounds[3] + acts[2].offsetHeight);
    scene.resize();
  }

  function draw(now) {
    const y = Math.max(0, window.scrollY);
    const i = bounds.findIndex(top => top > y);
    const target = i < 0 ? 4 : stops[i-1] + (stops[i] - stops[i-1]) *
      (y - bounds[i-1]) / (bounds[i] - bounds[i-1]);
    progress = previous ? target + (progress - target) * Math.exp((previous - now) / 95) : target;
    previous = now;
    scene.setProgress(progress);
    const digits = (parseFloat(duration) * Math.min(1, Math.max(0, (progress - 3) / .55))).toFixed(1) + " s";
    if (timer.textContent !== digits) timer.textContent = digits;
    home.classList.toggle("hit", progress >= 3.12);
    home.classList.toggle("sorted", progress > 1.8 && progress < 2.5);
    frame = window.requestAnimationFrame(draw);
  }

  function sync() {
    window.cancelAnimationFrame(frame);
    previous = null;
    const active = visible && !document.hidden;
    home.classList.toggle("running", active);
    if (active) {
      draw(window.performance.now());
      scene.start();
    } else scene.stop();
  }

  function pointer(event) {
    if (fine.matches) scene.setPointer(event.clientX / window.innerWidth - .5, .5 - event.clientY / window.innerHeight);
  }

  function dispose() {
    closed = true;
    window.cancelAnimationFrame(frame);
    visibility?.disconnect();
    layout?.disconnect();
    reveals?.disconnect();
    for (const animation of animations) animation.cancel();
    window.removeEventListener("pointermove", pointer);
    document.removeEventListener("visibilitychange", sync);
    canvas.removeEventListener("webglcontextlost", dispose);
    home.classList.remove("running", "cinema", "hit", "sorted");
    timer.textContent = duration;
    canvas.remove();
    scene?.dispose();
  }

  import("./scene.js").then(({ createScene }) => {
    if (closed) return;
    host.append(canvas);
    canvas.addEventListener("webglcontextlost", dispose);
    scene = createScene(canvas, { small: window.innerWidth <= 940 });
    home.classList.add("cinema");
    measure();
    sync();
    layout = new window.ResizeObserver(measure);
    layout.observe(home);
    layout.observe(canvas);
    for (const act of acts) layout.observe(act);
    visibility = new window.IntersectionObserver(([entry]) => {
      visible = entry.isIntersecting;
      sync();
    });
    visibility.observe(canvas);
    reveals = new window.IntersectionObserver(entries => {
      for (const { target, isIntersecting } of entries) {
        if (!isIntersecting) continue;
        reveals.unobserve(target);
        const items = target.matches(".recognition") ? [...target.children] : [target];
        items.forEach((node, index) => {
          const animation = node.animate([{ opacity: 0, transform: "translateY(24px)" }, { opacity: 1, transform: "none" }],
            { duration: 600, easing: "ease-out", delay: index * 40, fill: "backwards" });
          animations.add(animation);
          animation.onfinish = () => animations.delete(animation);
        });
      }
    });
    home.querySelectorAll(".act-copy, .home > .preview, .metrics, .recognise, footer, .recognition")
      .forEach(node => reveals.observe(node));
    window.addEventListener("pointermove", pointer);
    document.addEventListener("visibilitychange", sync);
  }).catch(dispose);
  return dispose;
}

export default function Story({ steps, duration, alerts, onSelectIp }) {
  const host = useRef(null);
  useEffect(() => {
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    const node = host.current;
    let cleanup;
    function update() {
      cleanup?.();
      cleanup = motion.matches ? null : mount(node, duration);
    }
    update();
    motion.addEventListener("change", update);
    return () => {
      motion.removeEventListener("change", update);
      cleanup?.();
    };
  }, [duration]);

  return (
    <>
      <div className="stage" ref={host} aria-hidden="true" />
      <h2 className="sr">How it works</h2>
      {steps.map(([title, description], index) => (
        <section className="act" key={title}>
          <div className="still">
            <div className="act-copy">
              <h3>{title}</h3>
              <p>{description}</p>
              {index === 2 && <div className="timer">
                <span className="sr">{duration}</span><span aria-hidden="true">{duration}</span>
              </div>}
            </div>
            {index === 1 && <div className="groups"><span>Normal</span><span>Attack</span></div>}
            {index === 2 && <figure className="preview impact">
              <div className="panel">
                <AlertList alerts={alerts?.slice(0, 1) ?? []} onSelectIp={onSelectIp} />
              </div>
              <figcaption>Sample data</figcaption>
            </figure>}
          </div>
        </section>
      ))}
    </>
  );
}
