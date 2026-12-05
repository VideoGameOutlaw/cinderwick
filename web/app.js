// Hand-written glue: strings go into wasm memory through cw_alloc, results
// come back as JSON in a shared output buffer.
const $ = (id) => document.getElementById(id);
let wasm;
let data = null;
let step = 0;
let examples = [];

async function load() {
  const bytes = await (await fetch('cinderwick.wasm')).arrayBuffer();
  const { instance } = await WebAssembly.instantiate(bytes, {});
  wasm = instance.exports;
}

function readOut(len) {
  const ptr = wasm.cw_out_ptr();
  return JSON.parse(new TextDecoder().decode(new Uint8Array(wasm.memory.buffer, ptr, len)));
}

function withBytes(bytes, f) {
  const ptr = wasm.cw_alloc(bytes.length);
  new Uint8Array(wasm.memory.buffer, ptr, bytes.length).set(bytes);
  try {
    return f(ptr, bytes.length);
  } finally {
    wasm.cw_free(ptr, bytes.length);
  }
}

function hexBytes(s) {
  const clean = s.replace(/[^0-9a-fA-F]/g, '');
  const out = [];
  for (let i = 0; i + 1 < clean.length; i += 2) out.push(parseInt(clean.slice(i, i + 2), 16));
  return new Uint8Array(out);
}

function setStatus(text, cls) {
  const s = $('status');
  s.textContent = text;
  s.className = 'status ' + (cls || '');
}

function verify() {
  const src = new TextEncoder().encode($('src').value);
  data = withBytes(src, (p, n) => readOut(wasm.cw_verify(p, n)));
  if (data.asm_error) {
    setStatus('Assembly error: ' + data.asm_error, 'bad');
    data = null;
    render();
    return;
  }
  const st = data.stats;
  const np = data.noprune.result === 'accepted' ? `${data.noprune.processed} insns` : `${data.noprune.result}`;
  const head = data.ok ? 'Accepted' : `Rejected at insn ${data.error.pc}: ${data.error.msg}`;
  setStatus(`${head}. ${st.processed} insns processed, ${st.states} states stored, ${st.prunes} pruned. Without pruning: ${np}.`, data.ok ? 'ok' : 'bad');
  $('log').textContent = data.log;
  step = 0;
  $('slider').max = String(Math.max(0, data.steps.length - 1));
  render();
}

function run() {
  const src = new TextEncoder().encode($('src').value);
  const pkt = hexBytes($('packet').value);
  const res = withBytes(src, (p, n) => withBytes(pkt, (q, m) => readOut(wasm.cw_run(p, n, q, m))));
  $('runout').textContent = res.error
    ? res.error
    : `r0 = ${res.r0}\n${res.steps} instructions executed` + (res.trace ? `\ntrace: ${res.trace}` : '');
}

function drawTimeline() {
  const c = $('timeline');
  const w = (c.width = Math.max(200, Math.floor(c.clientWidth * (window.devicePixelRatio || 1))));
  const h = c.height;
  const g = c.getContext('2d');
  g.fillStyle = '#110e0b';
  g.fillRect(0, 0, w, h);
  if (!data || !data.steps.length) {
    g.fillStyle = '#7d6c59';
    g.font = '13px Verdana, sans-serif';
    g.fillText('no steps yet', 10, h / 2 + 4);
    return;
  }
  const n = data.steps.length;
  const maxPc = Math.max(1, ...data.listing.map((l) => l.pc));
  const colors = { insn: '#b9a893', branch: '#ff8a3d', prune: '#6fc3ff', resume: '#ff8a3d', exit: '#7fd18b', error: '#ff6b6b' };
  for (let i = 0; i < n; i++) {
    const s = data.steps[i];
    const x = (i + 0.5) * (w / n);
    const y = 6 + (h - 12) * (s.pc / maxPc);
    g.fillStyle = colors[s.kind] || '#b9a893';
    const r = s.kind === 'insn' ? 1.5 : 3;
    g.fillRect(x - r, y - r, r * 2, r * 2);
  }
  const cx = (step + 0.5) * (w / n);
  g.strokeStyle = '#ff8a3d';
  g.lineWidth = 2;
  g.beginPath();
  g.moveTo(cx, 0);
  g.lineTo(cx, h);
  g.stroke();
}

function render() {
  const list = $('listing');
  list.textContent = '';
  const regs = $('regs');
  regs.textContent = '';
  if (!data) {
    $('stepinfo').textContent = '';
    drawTimeline();
    return;
  }
  const s = data.steps[step];
  const pruned = new Set(data.steps.filter((x) => x.kind === 'prune').map((x) => x.pc));
  for (const l of data.listing) {
    const li = document.createElement('li');
    li.value = l.pc;
    li.textContent = l.text;
    if (pruned.has(l.pc)) li.classList.add('pruned');
    if (data.error && data.error.pc === l.pc) li.classList.add('err');
    if (s && s.pc === l.pc) li.classList.add('cur');
    list.appendChild(li);
  }
  const cur = list.querySelector('.cur');
  if (cur) cur.scrollIntoView({ block: 'nearest' });
  $('slider').value = String(step);
  if (!s) {
    $('stepinfo').textContent = 'No steps recorded.';
    drawTimeline();
    return;
  }
  const what = { insn: 'after', branch: 'branch at', prune: 'pruned at', resume: 'resume at', exit: 'exit at', error: 'error at' }[s.kind];
  $('stepinfo').textContent = `Step ${step + 1} of ${data.steps.length}${data.truncated ? '+' : ''}: ${what} insn ${s.pc}` +
    (s.frame ? ` (frame ${s.frame})` : '') + (s.note ? ` - ${s.note}` : '');
  for (const r of s.regs) {
    const d = document.createElement('div');
    d.className = 'reg';
    d.setAttribute('aria-label', `R${r.r}`);
    const head = document.createElement('div');
    head.innerHTML = `<b>R${r.r}</b> <span class="t"></span> `;
    head.querySelector('.t').textContent = r.type;
    head.appendChild(document.createTextNode(r.text));
    d.appendChild(head);
    if (r.type === 'scalar' || r.text.includes('var=')) {
      const dl = document.createElement('dl');
      for (const [k, v] of [[`tnum (${r.kind})`, r.tnum], ['u64', r.u64], ['s64', r.s64], ['u32', r.u32], ['s32', r.s32]]) {
        const dt = document.createElement('dt');
        dt.textContent = k;
        const dd = document.createElement('dd');
        dd.textContent = v;
        dl.append(dt, dd);
      }
      d.appendChild(dl);
    }
    regs.appendChild(d);
  }
  drawTimeline();
}

function go(i) {
  if (!data) return;
  step = Math.max(0, Math.min(data.steps.length - 1, i));
  render();
}

function pickExample() {
  const e = examples[$('example').selectedIndex];
  $('src').value = e.src;
  verify();
}

async function main() {
  await load();
  const info = readOut(wasm.cw_examples());
  examples = info.examples;
  for (const e of examples) {
    const o = document.createElement('option');
    o.textContent = e.name.replace(/_/g, ' ');
    $('example').appendChild(o);
  }
  $('packet').value = info.packet;
  $('example').addEventListener('change', pickExample);
  $('verify').addEventListener('click', verify);
  $('run').addEventListener('click', run);
  $('prev').addEventListener('click', () => go(step - 1));
  $('next').addEventListener('click', () => go(step + 1));
  $('nextprune').addEventListener('click', () => {
    if (!data) return;
    const k = data.steps.findIndex((s, i) => i > step && s.kind === 'prune');
    if (k >= 0) go(k);
  });
  $('slider').addEventListener('input', (e) => go(Number(e.target.value)));
  window.addEventListener('resize', drawTimeline);
  pickExample();
  document.body.dataset.ready = 'true';
}

main().catch((e) => setStatus('Failed to load: ' + e, 'bad'));
