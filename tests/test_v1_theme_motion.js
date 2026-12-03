#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const assert = require('assert');
const theme = require(path.join(__dirname, '../router/static/v1-theme.js'));

const root = path.resolve(__dirname, '..');
const v1 = fs.readFileSync(path.join(root, 'router/static/v1.js'), 'utf8');
const themeSrc = fs.readFileSync(path.join(root, 'router/static/v1-theme.js'), 'utf8');
const html = fs.readFileSync(path.join(root, 'router/static/index.html'), 'utf8');
const server = fs.readFileSync(path.join(root, 'router/server.py'), 'utf8');

let passed = 0;
function test(name, fn) {
  fn();
  passed += 1;
  console.log('ok', name);
}

function memoryStorage(initial) {
  const data = Object.assign({}, initial);
  return {
    getItem(key) { return Object.prototype.hasOwnProperty.call(data, key) ? data[key] : null; },
    setItem(key, value) { data[key] = String(value); },
    removeItem(key) { delete data[key]; },
    get raw() { return data; },
  };
}

function createClock() {
  let now = 0;
  const timers = [];
  const frames = [];
  let id = 1;
  return {
    now: () => now,
    requestAnimationFrame(fn) {
      const handle = id++;
      frames.push({handle, fn});
      return handle;
    },
    cancelAnimationFrame(handle) {
      const index = frames.findIndex(item => item.handle === handle);
      if (index >= 0) frames.splice(index, 1);
    },
    setTimeout(fn, delay) {
      const handle = id++;
      timers.push({handle, fn, at: now + (delay || 0)});
      return handle;
    },
    clearTimeout(handle) {
      const index = timers.findIndex(item => item.handle === handle);
      if (index >= 0) timers.splice(index, 1);
    },
    pendingFrames() { return frames.length; },
    pendingTimers() { return timers.length; },
    advance(ms) {
      const target = now + ms;
      now = target;
      const dueTimers = timers.filter(item => item.at <= target);
      dueTimers.forEach(item => {
        const index = timers.indexOf(item);
        if (index >= 0) timers.splice(index, 1);
        item.fn();
      });
      const due = frames.splice(0, frames.length);
      due.forEach(item => item.fn(now));
    },
  };
}

test('motion prefs default to subtle with ambient on, and invalid storage falls back', () => {
  assert.strictEqual(theme.DEFAULT_MOTION_MODE, 'subtle');
  assert.strictEqual(theme.MOTION_STORAGE_KEY, 'hopworld-v1-theme-neon-fusion');
  assert.deepStrictEqual(theme.normalizeMotionPrefs(null), {motionMode: 'subtle', ambientEffectsEnabled: true});
  assert.deepStrictEqual(theme.normalizeMotionPrefs({motionMode: 'full', ambientEffectsEnabled: false}), {
    motionMode: 'full', ambientEffectsEnabled: false,
  });
  assert.deepStrictEqual(theme.normalizeMotionPrefs({motionMode: 'nope'}), {
    motionMode: 'subtle', ambientEffectsEnabled: true,
  });
  const store = memoryStorage({[theme.MOTION_STORAGE_KEY]: '{not json'});
  assert.deepStrictEqual(theme.readMotionPrefs(store), {motionMode: 'subtle', ambientEffectsEnabled: true});
  const broken = {getItem() { throw new Error('blocked'); }};
  assert.deepStrictEqual(theme.readMotionPrefs(broken), {motionMode: 'subtle', ambientEffectsEnabled: true});
});

test('motion storage is isolated from the default theme key', () => {
  const store = memoryStorage();
  theme.writeStoredTheme('neon-fusion', store);
  theme.writeMotionPrefs({motionMode: 'full', ambientEffectsEnabled: false}, store);
  assert.strictEqual(store.getItem(theme.STORAGE_KEY), 'neon-fusion');
  assert.strictEqual(store.getItem(theme.MOTION_STORAGE_KEY).includes('full'), true);
  assert.ok(!store.getItem(theme.STORAGE_KEY).includes('full'));
  theme.writeStoredTheme('default', store);
  assert.strictEqual(store.getItem(theme.STORAGE_KEY), 'default');
  assert.strictEqual(JSON.parse(store.getItem(theme.MOTION_STORAGE_KEY)).motionMode, 'full');
});

test('user off cannot be raised by system; reduced-motion and low-power lower motion', () => {
  const off = theme.effectiveMotion({motionMode: 'off', ambientEffectsEnabled: true}, {reducedMotion: true, lowPower: false});
  assert.strictEqual(off.mode, 'off');
  assert.strictEqual(off.ambient, false);
  const reduced = theme.effectiveMotion({motionMode: 'full', ambientEffectsEnabled: true}, {reducedMotion: true});
  assert.strictEqual(reduced.mode, 'off');
  assert.strictEqual(reduced.ambient, false);
  const low = theme.effectiveMotion({motionMode: 'full', ambientEffectsEnabled: true}, {lowPower: true});
  assert.strictEqual(low.mode, 'subtle');
  assert.strictEqual(low.ambient, false);
  const save = theme.effectiveMotion({motionMode: 'subtle', ambientEffectsEnabled: true}, {saveData: true});
  assert.strictEqual(save.ambient, false);
  const normal = theme.effectiveMotion({motionMode: 'full', ambientEffectsEnabled: true}, {});
  assert.strictEqual(normal.mode, 'full');
  assert.strictEqual(normal.ambient, true);
  const noAmbient = theme.effectiveMotion({motionMode: 'full', ambientEffectsEnabled: false}, {});
  assert.strictEqual(noAmbient.ambient, false);
});

test('status transitions fire once; unknown is not success; same poll does not retrigger', () => {
  const clock = createClock();
  const motion = theme.createMotionRuntime({
    now: clock.now,
    requestAnimationFrame: clock.requestAnimationFrame,
    cancelAnimationFrame: clock.cancelAnimationFrame,
    theme: 'neon-fusion',
  });
  const classes = new Set();
  const el = {
    id: 'health',
    classList: {
      add: name => classes.add(name),
      remove: (...names) => names.forEach(name => classes.delete(name)),
    },
  };
  const first = motion.noteStatus(el, 'connecting');
  assert.strictEqual(first.triggered, true);
  assert.ok(classes.has('nf-is-connecting'));
  const again = motion.noteStatus(el, 'connecting');
  assert.strictEqual(again.triggered, false);
  const ok = motion.noteStatus(el, 'online');
  assert.strictEqual(ok.triggered, true);
  assert.strictEqual(ok.kind, 'ok');
  assert.ok(!classes.has('nf-is-connecting'));
  assert.ok(classes.has('nf-status-ok'));
  const okAgain = motion.noteStatus(el, 'online');
  assert.strictEqual(okAgain.triggered, false);
  motion.statusMemory.clear();
  const unknown = motion.noteStatus(el, 'unknown');
  assert.strictEqual(unknown.triggered, false);
  const fromUnknown = motion.noteStatus(el, 'running');
  assert.strictEqual(fromUnknown.triggered, false);
  const failed = motion.noteStatus(el, 'error');
  assert.strictEqual(failed.triggered, true);
  assert.strictEqual(failed.kind, 'error');
});

test('chart lerp joins finite samples, skips gaps, ends on the exact new value, and cleans up', () => {
  const clock = createClock();
  const motion = theme.createMotionRuntime({
    now: clock.now,
    requestAnimationFrame: clock.requestAnimationFrame,
    cancelAnimationFrame: clock.cancelAnimationFrame,
    theme: 'neon-fusion',
  });
  const previous = [
    {timestamp: 1, up_bytes: 10, down_bytes: 20, total_bytes: 30},
    {timestamp: 2, up_bytes: 20, down_bytes: 40, total_bytes: 60},
  ];
  const next = [
    {timestamp: 1, up_bytes: 10, down_bytes: 20, total_bytes: 30},
    {timestamp: 2, up_bytes: 20, down_bytes: 40, total_bytes: 60},
    {timestamp: 3, up_bytes: 40, down_bytes: 80, total_bytes: 120},
  ];
  assert.strictEqual(motion.canLerpChart(previous, next), true);
  const mid = motion.interpolateChartSamples(previous, next, 0.5);
  assert.strictEqual(mid[2].total_bytes, 90);
  assert.strictEqual(next[2].total_bytes, 120);
  const gapNext = [
    {timestamp: 1, up_bytes: 10, down_bytes: 20, total_bytes: 30},
    {timestamp: 2, up_bytes: 20, down_bytes: 40, total_bytes: 60},
    {timestamp: 3, up_bytes: null, down_bytes: null, total_bytes: null},
  ];
  assert.strictEqual(motion.canLerpChart(previous, gapNext), false);
  let paints = 0;
  motion.liveChartSamples('live', previous, () => { paints += 1; });
  const frame = motion.liveChartSamples('live', next, () => { paints += 1; });
  assert.ok(frame[2].total_bytes < 120);
  clock.advance(520);
  clock.advance(16);
  const entry = motion.charts.get('live');
  assert.strictEqual(entry.display[2].total_bytes, 120);
  assert.strictEqual(next[2].total_bytes, 120);
  const framesAfter = clock.pendingFrames();
  motion.setPaused(true);
  assert.ok(clock.pendingFrames() <= framesAfter);
  assert.strictEqual(motion.isPaused(), true);
});

test('visibility and theme leave cancel animation work and repeated bind does not stack listeners', () => {
  const motion = theme.createMotionRuntime();
  const listeners = [];
  const doc = {
    hidden: false,
    documentElement: {getAttribute: () => 'neon-fusion', setAttribute() {}, removeAttribute() {}},
    body: {insertBefore() {}, firstChild: null},
    addEventListener(type, fn) { listeners.push({type, fn}); },
    removeEventListener(type, fn) { const i = listeners.findIndex(item => item.type === type && item.fn === fn); if (i >= 0) listeners.splice(i, 1); },
    getElementById() { return null; },
    createElement() { return {className: '', style: {}, setAttribute() {}, replaceChildren() {}}; },
    querySelector() { return null; },
  };
  motion.bindLifecycle(doc);
  motion.bindLifecycle(doc);
  assert.strictEqual(listeners.filter(item => item.type === 'visibilitychange').length, 1);
  motion.unbindLifecycle();
  assert.strictEqual(listeners.length, 0);
  assert.strictEqual(motion.isBound(), false);
});

test('a chart outside the viewport uses real samples without scheduling frames', () => {
  const clock = createClock();
  const canvas = {};
  let visibility;
  const doc = {
    documentElement: {getAttribute: () => 'neon-fusion'},
    getElementById: () => canvas,
  };
  const motion = theme.createMotionRuntime({
    document: doc,
    requestAnimationFrame: clock.requestAnimationFrame,
    window: {IntersectionObserver: class {
      constructor(callback) { visibility = callback; }
      observe() {}
    }},
  });
  motion.watchCanvas(canvas);
  visibility([{target: canvas, isIntersecting: false}]);
  const previous = [{timestamp: 1, total_bytes: 10}, {timestamp: 2, total_bytes: 20}];
  const next = [previous[1], {timestamp: 3, total_bytes: 30}];
  motion.liveChartSamples('live', previous);
  assert.strictEqual(motion.liveChartSamples('live', next), next);
  assert.strictEqual(clock.pendingFrames(), 0);
});

test('v1.js hooks real render paths and does not add fetches or intervals for motion', () => {
  assert.ok(v1.includes('hopworldTheme?.motion?.noteStatus?.(byId(\'v1-health\').parentElement, \'online\')'));
  assert.ok(v1.includes('hopworldTheme?.motion?.noteStatus?.(status, state)'));
  assert.ok(v1.includes("noteStatus?.(byId('v1-health').parentElement, 'connecting')"));
  assert.ok(v1.includes('motion.liveChartSamples(id, samples'));
  assert.ok(v1.includes('applyMetricCards?.(box, cards, entries)'));
  assert.ok(v1.includes('motion.animateResourceRing === \'function\''));
  assert.ok(v1.includes('applyResourceRing(dial, percent, color)'));
  assert.ok(v1.includes("themeColor('--v1-resource-cpu'"));
  assert.ok(v1.includes('const seriesSamples = displaySamples || samples'));
  assert.ok(v1.includes("setInterval(() => { if (!document.hidden) void loadSystem(); }, 30000)"));
  const motionIntervals = [...themeSrc.matchAll(/setInterval/g)];
  assert.strictEqual(motionIntervals.length, 0, 'theme motion must not start a polling interval');
  assert.ok(!themeSrc.includes('fetch('));
  assert.ok(!themeSrc.includes('/api/'));
  assert.ok(v1.includes('蓝色为下行，绿色为上行'));
  assert.ok(html.includes('id="v1-theme-motion"'));
  assert.ok(html.includes('option value="subtle">轻柔（推荐）'));
  assert.ok(html.includes('option value="full">完整'));
  assert.ok(html.includes('option value="off">关闭'));
  assert.ok(html.includes('id="v1-theme-ambient"'));
  assert.ok(html.includes('hopworld-v1-theme-neon-fusion'));
  assert.ok(!html.includes('name="motionMode"'));
  assert.ok(server.includes('/v1-theme.js'));
  assert.ok(!server.includes('v1-theme-motion.js'));
});


test('subtle ambient has two orbs and no particles; full keeps a low particle count', () => {
  assert.deepStrictEqual(theme.PARTICLE_COUNTS, {full: 8, subtle: 0, off: 0});
  assert.deepStrictEqual(theme.ORB_COUNTS, {full: 2, subtle: 2, off: 0});
  const created = [];
  const body = {
    firstChild: {id: 'topbar'},
    insertBefore(node, ref) { this.firstChild = node; node.parentNode = this; this.ref = ref; },
    removeChild(node) { if (this.firstChild === node) this.firstChild = this.ref || null; node.parentNode = null; return node; },
  };
  const fake = {
    documentElement: {
      attrs: {'data-theme': 'neon-fusion'},
      getAttribute(name) { return this.attrs[name] || null; },
      setAttribute(name, value) { this.attrs[name] = value; },
      removeAttribute(name) { delete this.attrs[name]; },
    },
    body,
    createElement(tag) {
      const node = {tag, className: '', style: {}, children: [], parentNode: null, setAttribute() {}, replaceChildren(...items) { this.children = items; }};
      created.push(node);
      return node;
    },
  };
  const store = memoryStorage({
    'hopworld-v1-theme': 'neon-fusion',
    'hopworld-v1-theme-neon-fusion': JSON.stringify({motionMode: 'subtle', ambientEffectsEnabled: true}),
  });
  const motion = theme.createMotionRuntime({document: fake, storage: store, theme: 'neon-fusion'});
  motion.ensureAmbient(fake, theme.effectiveMotion({motionMode: 'subtle', ambientEffectsEnabled: true}, {}));
  const subtleLayer = created.find(node => node.className === 'nf-ambient');
  assert.ok(subtleLayer);
  assert.strictEqual(subtleLayer.children.filter(node => String(node.className).includes('nf-orb')).length, 2);
  assert.strictEqual(subtleLayer.children.filter(node => String(node.className).includes('nf-particle')).length, 0);
  motion.ensureAmbient(fake, theme.effectiveMotion({motionMode: 'full', ambientEffectsEnabled: true}, {}));
  assert.strictEqual(subtleLayer.children.filter(node => String(node.className).includes('nf-orb')).length, 2);
  assert.strictEqual(subtleLayer.children.filter(node => String(node.className).includes('nf-particle')).length, 8);
  motion.ensureAmbient(fake, {mode: 'off', ambient: false});
  assert.strictEqual(subtleLayer.parentNode, null);
});

test('resource rings paint the first real value, lerp later changes, and stay still when unchanged', () => {
  const clock = createClock();
  const motion = theme.createMotionRuntime({
    now: clock.now,
    requestAnimationFrame: clock.requestAnimationFrame,
    cancelAnimationFrame: clock.cancelAnimationFrame,
    theme: 'neon-fusion',
  });
  const painted = [];
  const dial = {id: 'cpu'};
  motion.animateResourceRing(dial, 40, '#A867FF', (value, color) => painted.push([value, color]));
  assert.deepStrictEqual(painted, [[40, '#A867FF']]);
  assert.strictEqual(clock.pendingFrames(), 0);
  motion.animateResourceRing(dial, 40, '#A867FF', (value, color) => painted.push([value, color]));
  assert.strictEqual(painted.length, 2);
  assert.deepStrictEqual(painted[1], [40, '#A867FF']);
  assert.strictEqual(clock.pendingFrames(), 0);
  motion.animateResourceRing(dial, 80, '#A867FF', (value) => painted.push(value));
  assert.ok(clock.pendingFrames() >= 1);
  clock.advance(16);
  const mid = painted[painted.length - 1];
  assert.ok(typeof mid === 'number' && mid > 40 && mid < 80, mid);
  clock.advance(400);
  clock.advance(16);
  assert.strictEqual(painted[painted.length - 1], 80);
  assert.strictEqual(clock.pendingFrames(), 0);
  const before = painted.length;
  motion.animateResourceRing(dial, null, '#A867FF', (value) => painted.push(value));
  assert.strictEqual(painted[painted.length - 1], null);
  assert.strictEqual(clock.pendingFrames(), 0);
  assert.ok(painted.length === before + 1);
});

test('first metric text does not count up from a fake zero; later real changes highlight and end exactly', () => {
  const clock = createClock();
  const motion = theme.createMotionRuntime({
    now: clock.now,
    requestAnimationFrame: clock.requestAnimationFrame,
    cancelAnimationFrame: clock.cancelAnimationFrame,
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
    theme: 'neon-fusion',
  });
  const classes = new Set();
  const node = {
    textContent: '—',
    classList: {add: name => classes.add(name), remove: name => classes.delete(name)},
    style: {},
  };
  motion.animateMetricText(node, '37%');
  assert.strictEqual(node.textContent, '37%');
  assert.ok(classes.has('nf-metric-enter'));
  assert.ok(!classes.has('nf-metric-change'));
  assert.strictEqual(clock.pendingFrames(), 0);
  clock.advance(400);
  classes.clear();
  motion.animateMetricText(node, '48%');
  assert.ok(classes.has('nf-metric-change'));
  assert.ok(clock.pendingFrames() >= 1);
  clock.advance(16);
  const mid = Number(String(node.textContent).replace('%', ''));
  assert.ok(mid > 37 && mid < 48, node.textContent);
  clock.advance(400);
  clock.advance(16);
  assert.strictEqual(node.textContent, '48%');
});

test('stable online keeps a persistent class; intro fade plays only once per theme entry', () => {
  const classes = new Set();
  const el = {id: 'health', classList: {add: name => classes.add(name), remove: (...names) => names.forEach(name => classes.delete(name))}};
  const motion = theme.createMotionRuntime({theme: 'neon-fusion'});
  motion.noteStatus(el, 'online');
  assert.ok(classes.has('nf-is-online'));
  motion.noteStatus(el, 'online');
  assert.ok(classes.has('nf-is-online'));
  motion.noteStatus(el, 'error');
  assert.ok(!classes.has('nf-is-online'));
  const topbar = {classList: {add(name) { this.added = (this.added || []).concat(name); }, remove() {}}, offsetWidth: 1};
  const doc = {
    documentElement: {getAttribute: () => 'neon-fusion', setAttribute() {}, removeAttribute() {}},
    querySelector: (sel) => sel === '.topbar' ? topbar : null,
  };
  motion.playIntro(doc, {mode: 'subtle', ambient: true});
  motion.playIntro(doc, {mode: 'subtle', ambient: true});
  assert.deepStrictEqual(topbar.classList.added, ['nf-intro']);
});

console.log(`test_v1_theme_motion.js ${passed} ok`);
