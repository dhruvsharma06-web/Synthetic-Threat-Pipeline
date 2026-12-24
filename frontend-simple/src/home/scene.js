import {
  AdditiveBlending, BufferAttribute, BufferGeometry, DoubleSide, Mesh,
  OrthographicCamera, PlaneGeometry, Points, Scene, ShaderMaterial,
  Vector2, Vector4, WebGLRenderer,
} from "three";

const common = `
  uniform float p, clockTime, born, aspect, mobile, pixel;
  uniform vec2 shift;
  uniform vec4 hits[8];
  const vec3 red = vec3(1., .075, .12);
  float learn() { return smoothstep(1.36, 1.98, p); }
  float fade() { return smoothstep(3.2, 3.9, p); }
  float radius() { return mix(.62, .89, smoothstep(0., 1.27, p)) * mix(1., min(.68, aspect), mobile); }
  vec2 center() {
    return mix(vec2(.63 * aspect, .04), vec2(0., -.39), mobile) + shift * (1. - learn());
  }
  vec2 focusPoint() { return mix(vec2(.46 * aspect, .08), vec2(0., -.22), mobile); }
  float scaleGroup() { return min(.5, aspect * mix(.32, .54, mobile)); }
  vec4 projectPoint(vec2 v) { return vec4(v.x / aspect, v.y, 0., 1.); }
`;

const field = `
  varying vec2 screen;
  void main() {
    vec2 q = (screen - center()) / radius();
    float d = length(q);
    vec3 n = vec3(q, sqrt(max(0., 1. - d*d)));
    float side = .56 + .44 * dot(q, vec2(-.8, .6));
    float edge = abs(1. - d);
    float angle = d < .0001 ? 0. : atan(q.y, q.x);
    float burn = .8 + .3 * sin(angle * 5. + clockTime * .8) * sin(angle * 3. - clockTime * .5);
    float lit = smoothstep(0., .35, born * 1.35 - abs(angle - 2.5 + 6.283 * step(angle, -.64)) / 3.142);
    float rim = pow(1. - n.z, 5.) * step(d, 1.) + exp(-edge * 190.);
    vec3 color = red * max(.08, side) * burn * (rim + .4 * exp(-edge * 13.) + .13 * exp(-edge * 3.5));
    color += vec3(1., .5, .36) * exp(-edge * 380.) * max(0., side) * burn;
    color *= lit;
    for (int i=0; i<8; i++) {
      float age = hits[i].w;
      float dist = length(n - hits[i].xyz);
      float ring = abs(dist - age * 1.35);
      color += red * step(0., age) * step(d, 1.) * (1. - smoothstep(.0, .66, age))
        * (exp(-ring * 95.) + .35 * exp(-ring * 14.) + 2. * exp(-dist * 14.));
    }
    color *= 1. - smoothstep(1.32, 1.76, p);
    vec2 local = (screen - focusPoint()) / scaleGroup();
    float plane = abs(local.x + .13 * local.y);
    color += vec3(1., .68, .68) * learn() * (1. - smoothstep(2.4, 2.91, p))
      * (.7 * exp(-plane * 180.) + .13 * exp(-plane * 12.)) * exp(-local.y * local.y);
    float r = length(screen - focusPoint());
    float blast = max(0., p - 3.);
    float after = 1. - smoothstep(.12, .62, blast);
    float flash = 1. - smoothstep(.02, .2, blast);
    color += red * smoothstep(2.55, 3., p) * flash * (3.4 * exp(-r * 15.) + .55 * exp(-r * 3.2));
    color += vec3(1., .72, .66) * smoothstep(2.8, 3., p) * flash * 2.4 * exp(-r * 38.);
    for (int i=0; i<3; i++) {
      float wave = abs(r - (blast - float(i) * .07) * 4.2);
      color += red * smoothstep(0., .02, blast - float(i) * .07) * after * (exp(-wave * 70.) + .4 * exp(-wave * 11.)) / float(i + 1);
    }
    float horizon = abs(screen.y + .68 + .2 * mobile + .12 * screen.x * screen.x);
    color += red * fade() * (.2 * exp(-horizon * 6.) + .4 * exp(-horizon * 150.));
    color += (fract(sin(dot(gl_FragCoord.xy, vec2(12.9898, 78.233))) * 43758.5453) - .5) / 200.;
    gl_FragColor = vec4(color, 1.);
  }
`;

const particles = `
  attribute vec3 groupPos, ground, seed;
  varying vec3 tint;
  void main() {
    float delay = seed.x;
    float attack = seed.y;
    float split = smoothstep(1.29 + delay * .32, 1.86 + delay * .17, p);
    float collapse = smoothstep(2.38 + delay * .24, 3., p);
    float settle = smoothstep(3.45 + delay * .18, 4., p);
    float a = position.x + clockTime * position.z;
    float h = position.y;
    float rad = seed.z > 1. ? seed.z * mix(2.4, 1., born) : sqrt(max(0., 1. - h*h));
    vec3 v = vec3(rad * cos(a), h, rad * sin(a));
    v.yz = mat2(.95, .31, -.31, .95) * v.yz;
    v.xy = mat2(.92, .39, -.39, .92) * v.xy;
    vec2 at = center() + v.xy * radius() * (1. + .13 * v.z);
    float front = smoothstep(-.4, 1., v.z);
    float opacity = mix(1., .02, step(v.z, 0.) * step(length(v.xy), 1.)) * born;
    opacity *= seed.z > 1. ? .45 + .55 * front
      : mix(.16 + .84 * smoothstep(.59, 1., length(v.xy)), 1., smoothstep(.95, 1.48, p));
    float hot = step(.8, delay);
    if (position.z < 0.) {
      int i = int(-position.z - 1.);
      float age = hits[i].w;
      at = center() + radius() * (hits[i].xy + vec2(cos(a), sin(a)) * age * (.2 + delay));
      opacity = step(0., age) * (1. - smoothstep(.0, .48, age));
      hot = 1.;
    }
    vec3 g = groupPos;
    float turn = clockTime * mix(.09, .29, attack);
    g.xz = mat2(cos(turn), sin(turn), -sin(turn), cos(turn)) * g.xz;
    g.xy = mat2(.97, .24, -.24, .97) * g.xy;
    g.yz = mat2(.93, .37, -.37, .93) * g.yz;
    g += attack * .022 * sin(clockTime * vec3(5.1, 6.3, 4.7) + delay * 40.);
    g.x += mix(-1., 1., attack);
    vec2 dest = focusPoint() + g.xy * scaleGroup() * (1. + .12 * g.z);
    at = mix(at, dest, split);
    at = mix(at, focusPoint(), collapse * attack);
    float depth = clamp(.62 + .7 * g.z, .12, 1.3);
    opacity = mix(opacity, depth, split) * (1. - collapse * (1. - attack));
    opacity *= 1. - .92 * collapse * attack * (1. - smoothstep(3., 3.1, p));
    float burst = 1. - exp(-5. * max(0., p - 3.));
    float spin = a * 7. + delay * 40. + burst * .5;
    at += attack * burst * vec2(cos(spin), sin(spin)) * (.12 + 2.1 * fract(delay * 13.));
    opacity *= mix(1., .7, smoothstep(3., 3.5, p));
    at = mix(at, vec2(ground.x * aspect, ground.y - .2 * mobile - .12 * ground.x * ground.x * aspect * aspect), settle);
    opacity = mix(opacity, .34 * ground.z * (.6 + .4 * sin(clockTime * 1.7 + delay * 60.)), settle);
    tint = mix(vec3(.84, .87, .92), red, mix(mix(hot, attack, split), 1., settle));
    tint *= opacity * (.32 + .68 * fract(delay * 37.));
    gl_Position = projectPoint(at);
    gl_PointSize = pixel * max(1., 1.1 + 1.8 * fract(delay * 71.) + .8 * mix(v.z, g.z, split));
  }
`;

const comets = `
  varying vec2 trail;
  varying float shown;
  void main() {
    vec4 hit = hits[int(position.x)];
    vec2 dir = normalize(hit.xy + vec2(.06, .03));
    float t = max(0., -hit.w) + position.y * .2;
    vec2 at = center() + hit.xy * radius() + dir * t * (1.8 + aspect);
    gl_Position = projectPoint(at + vec2(-dir.y, dir.x) * position.z * mix(.013, .004, position.y));
    trail = position.yz;
    shown = step(-.6, hit.w) * (1. - smoothstep(.0, .12, hit.w)) * (1. - smoothstep(1.32, 1.6, p));
  }
`;

function cloud(count) {
  const geo = new BufferGeometry();
  const attributes = { position: [], groupPos: [], ground: [], seed: [] };
  const random = Math.random;
  const width = count > 20000 ? 11 : 9;
  for (let i = 0; i < count; i++) {
    const a = random() * Math.PI * 2;
    const attack = i % 2;
    const band = i % 7;
    const shell = i % 3 === 0;
    const radius = shell ? 1 : 1.2 + band * .115 + random() * .07 + .25 * random() ** 6;
    const h = shell ? random() * 2 - 1 : (random() - .5) * .035;
    const speed = i < 960 ? -1 - i % 8 : shell ? .06 : .62 / radius ** 1.5;
    attributes.position.push(a, h, speed);
    attributes.seed.push(random(), attack, radius);
    const loose = () => (random() - .5) * .024;
    if (attack) {
      const strand = i % 3;
      const r = .42 + .24 * Math.cos(5 * a + strand * 2);
      const turn = 3 * a + strand * .7;
      attributes.groupPos.push(r * Math.cos(turn) + loose(), .62 * Math.sin(5 * a + strand * 2) + loose(), r * Math.sin(turn) + loose());
    } else {
      const j = Math.floor(i / 2);
      const grid = n => (Math.floor(n) % width / (width - 1) - .5) * 1.02 + loose() * .3;
      attributes.groupPos.push(grid(j), grid(j / width), grid(j / width ** 2));
    }
    attributes.ground.push(random() * 2 - 1, -.68 + (random() - .5) * random() ** 3, random());
  }
  for (const [key, values] of Object.entries(attributes)) {
    geo.setAttribute(key, new BufferAttribute(new Float32Array(values), 3));
  }
  return geo;
}

export function createScene(canvas, { small }) {
  const renderer = new WebGLRenderer({ canvas, antialias: false });
  const scene = new Scene();
  const camera = new OrthographicCamera();
  const pointer = new Vector2();
  const hits = Array.from({ length: 8 }, () => new Vector4(0, 0, 1, -1));
  const rounds = hits.map(() => null);
  const uniforms = {
    hits: { value: hits }, shift: { value: new Vector2() }, clockTime: { value: 0 }, born: { value: 0 },
    aspect: { value: 1 }, mobile: { value: 0 }, pixel: { value: 1 }, p: { value: 0 },
  };
  function add(Type, geometry, vertex, fragment) {
    const material = new ShaderMaterial({
      uniforms, vertexShader: common + vertex, fragmentShader: common + fragment,
      transparent: true, side: DoubleSide, blending: AdditiveBlending, depthTest: false, depthWrite: false,
    });
    const object = new Type(geometry, material);
    object.frustumCulled = false;
    scene.add(object);
  }
  add(Mesh, new PlaneGeometry(2, 2), `
    varying vec2 screen;
    void main() {
      screen = position.xy * vec2(aspect, 1.);
      gl_Position = vec4(position, 1.);
    }`, field);
  add(Points, cloud(small ? 14000 : 36000), particles, `
    varying vec3 tint;
    void main() {
      float r = length(gl_PointCoord - .5);
      gl_FragColor = vec4(tint, 1. - smoothstep(.08, .5, r));
    }`);
  const lines = new BufferGeometry();
  lines.setAttribute("position", new BufferAttribute(new Float32Array(
    hits.flatMap((_, i) => [i,0,-1, i,0,1, i,1,1, i,0,-1, i,1,1, i,1,-1])), 3));
  add(Mesh, lines, comets, `
    varying vec2 trail;
    varying float shown;
    void main() {
      float across = 1. - abs(trail.y);
      float along = (1. - trail.x) * (1. - trail.x);
      gl_FragColor = vec4(mix(red, vec3(1., .85, .8), across * across * along * along), across * along * shown);
    }`);

  let frame, last, frames = 0, elapsed = 0, quality = 1;
  function resize() {
    const w = canvas.clientWidth || 1;
    const h = canvas.clientHeight || 1;
    uniforms.aspect.value = w / h;
    uniforms.mobile.value = w <= 940 ? 1 : 0;
    uniforms.pixel.value = quality * Math.min(window.devicePixelRatio, small || w <= 940 ? 1.5 : 1.75);
    renderer.setDrawingBufferSize(w, h, uniforms.pixel.value);
  }
  function render(now) {
    const dt = last == null ? 0 : Math.max(0, now - last);
    last = now;
    if (dt && frames < 90) {
      elapsed += dt;
      if (++frames === 90 && elapsed > 90 * 24) {
        quality = .72;
        resize();
      }
    }
    uniforms.clockTime.value += Math.min(dt, 80) / 1000;
    uniforms.shift.value.lerp(pointer, 1 - Math.exp(-dt / 180));
    const time = uniforms.clockTime.value;
    uniforms.born.value = 1 - (1 - Math.min(1, time / 2.2)) ** 3;
    hits.forEach((hit, i) => {
      const turn = time / 2.4 + i / 8;
      const round = Math.floor(turn);
      if (rounds[i] !== round) {
        rounds[i] = round;
        const p = uniforms.p.value;
        const live = time > 1.6 && p < 1.4 && (p > .55 || i % 4 === 0);
        const angle = Math.random() * Math.PI * 2;
        const reach = .3 + .62 * Math.random();
        hit.set(reach * Math.cos(angle), reach * Math.sin(angle), live ? Math.sqrt(1 - reach * reach) : 0, -1);
      }
      hit.w = hit.z ? (turn - round) * 2.4 - .6 : -1;
    });
    renderer.render(scene, camera);
    frame = window.requestAnimationFrame(render);
  }
  function stop() {
    window.cancelAnimationFrame(frame);
    frame = last = undefined;
  }
  return {
    setProgress(p) { uniforms.p.value = p; },
    setPointer(x, y) { pointer.set(x * .09, y * .07); },
    resize, stop,
    start() { if (frame == null) render(window.performance.now()); },
    dispose() {
      stop();
      for (const object of scene.children) {
        object.geometry.dispose();
        object.material.dispose();
      }
      renderer.dispose();
      renderer.forceContextLoss();
    },
  };
}
