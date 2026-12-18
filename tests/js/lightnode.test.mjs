// Unit tests for web/lightnode.js — run with: node --test tests/js/lightnode.test.mjs
// Golden vectors come from tools/gen_lightnode_vectors.py (knitweb.core.canonical
// + knitweb.core.crypto); tests/test_lightnode_vectors.py checks the Python side.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as LN from '../../web/lightnode.js';
import { secp256k1 } from '../../web/vendor/noble-curves-secp256k1-2.5.1.js';

const FIX = new URL('../fixtures/', import.meta.url);
const V = JSON.parse(readFileSync(new URL('lightnode_vectors.json', FIX), 'utf8'));

const untag = v => {
  if (Array.isArray(v)) return v.map(untag);
  if (v && typeof v === 'object') {
    if ('$bytes' in v) return LN.unhex(v.$bytes);
    if ('$int' in v) return BigInt(v.$int);
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, untag(x)]));
  }
  return v;
};

/* ----------------------------------------------------- canonical + CID */

test('canonical CBOR and CIDv1 match canonical.py for every golden vector', async () => {
  for (const vec of V.canonical) {
    const bytes = LN.encode(untag(vec.value));
    assert.equal(LN.hex(bytes), vec.cbor, vec.name);
    assert.equal(await LN.cid(untag(vec.value)), vec.cid, vec.name);
    assert.equal(LN.hex(LN.encode(LN.decode(LN.unhex(vec.cbor)))), vec.cbor, `${vec.name} round trip`);
  }
});

test('floats and out-of-range integers are refused, like canonical.py', () => {
  assert.throws(() => LN.encode(1.5), LN.CanonicalError);
  assert.throws(() => LN.encode({ a: [0.1] }), LN.CanonicalError);
  assert.throws(() => LN.encode(2 ** 60), /BigInt/);
  assert.throws(() => LN.encode(1n << 64n), LN.CanonicalError);
  assert.throws(() => LN.encode({ a: undefined }), LN.CanonicalError);
  let reviverContext = false;                                // JSON.parse source access: Node 21+, Chrome 114+
  JSON.parse('1', (k, v, ctx) => { reviverContext = !!ctx?.source; return v; });
  if (reviverContext) {
    assert.throws(() => LN.parseJsonExact('{"a":1.0}'), /float/);
    const big = LN.parseJsonExact('{"n":18446744073709551615}');
    assert.equal(big.n, 18446744073709551615n);
    assert.equal(LN.hex(LN.encode(big.n)), V.canonical.find(c => c.name === 'u64max').cbor);
  } else {
    assert.throws(() => LN.encode(LN.parseJsonExact('{"n":18446744073709551615}').n), LN.CanonicalError);
  }
});

test('strict decoder rejects non-canonical bytes', () => {
  for (const bad of ['1805', 'a2616201616101', 'a2616101616102', '0000', '9f00ff', 'f97c00']) {
    assert.throws(() => LN.decode(LN.unhex(bad)), LN.CanonicalError, bad);
  }
});

test('Merkle root matches crypto.merkle_root', async () => {
  for (const { n, root } of V.merkle) {
    const leaves = [];
    for (let i = 0; i < n; i++) leaves.push(await LN.sha256(LN.encode(i)));
    assert.equal(LN.hex(await LN.merkleRoot(leaves)), root, `n=${n}`);
  }
});

/* -------------------------------------------------------- signatures */

test('secp256k1 verifier agrees with knitweb.core.crypto (frozen vectors)', async () => {
  for (const v of V.secp256k1) {
    assert.equal(await LN.secp256k1Verify(v.pub, LN.unhex(v.msg), v.sig), v.valid, v.name);
  }
});

test('secp256k1 verifier refuses non-canonical key and signature notation, like crypto.verify', async () => {
  const respelled = V.secp256k1.filter(v => v.noncanonical);
  assert.deepEqual(new Set(respelled.map(v => v.noncanonical)), new Set(['pub', 'sig']));
  for (const v of respelled) {
    assert.equal(await LN.secp256k1Verify(v.pub, LN.unhex(v.msg), v.sig), false, v.name);
  }
  const ok = V.secp256k1.find(v => v.name === 'valid');
  for (const bad of [null, undefined, 42, LN.unhex(ok.pub)]) {
    assert.equal(await LN.secp256k1Verify(bad, LN.unhex(ok.msg), ok.sig), false, `pub ${typeof bad}`);
    assert.equal(await LN.secp256k1Verify(ok.pub, LN.unhex(ok.msg), bad), false, `sig ${typeof bad}`);
  }
});

test('high-s signatures are still accepted: the vendored library is given the low-s twin (#434)', async () => {
  // The library refuses high-s by default; verify accepts both forms until the protocol decides.
  const sigs = JSON.parse(readFileSync(new URL('../../spec/vectors/v1/signatures.json', import.meta.url), 'utf8'));
  const high = sigs.cases.filter(c => c.why === 'high-s-twin');
  assert.ok(high.some(c => c.id === 'signatures/verify/live-feed-head-high-s'), 'the live feed head is among them');
  for (const c of high) {
    assert.equal(c.expect, 'accept-for-now', c.id);
    assert.equal(LN.isLowS(c.sig), false, c.id);
    assert.equal(await LN.secp256k1Verify(c.pub, LN.unhex(c.msg), c.sig), true, c.id);
    assert.equal(await LN.secp256k1Verify(c.pub, LN.unhex(c.msg), LN.canonicalSignature(c.sig)), true, `${c.id} low-s twin`);
    const digest = await LN.sha256(LN.unhex(c.msg));
    const compact = secp256k1.Signature.fromBytes(LN.unhex(c.sig), 'der').toBytes('compact');
    assert.equal(secp256k1.verify(compact, digest, LN.unhex(c.pub), { prehash: false }), false, `${c.id} library alone`);
  }
});

test('the real FinField ops-feed head verifies; a changed root does not', async () => {
  const h = V.feed_head.head;
  assert.equal(await LN.secp256k1Verify(h.feed, LN.feedHeadSignable(h), h.sig), true);
  const forged = { ...h, root: h.root.replace(/^8/, '9') };
  assert.equal(await LN.secp256k1Verify(h.feed, LN.feedHeadSignable(forged), h.sig), false);
});

test('light-node records signed in Python (Ed25519, P-256) verify in JS', async () => {
  for (const v of V.node_records) {
    assert.deepEqual(await LN.verifyNodeRecord(v.record), { ok: true }, v.name);
    assert.equal(await LN.cid(v.record), v.cid, v.name);
    assert.equal(LN.nodeIdFor(v.record.pubkey.alg, LN.unhex(v.record.pubkey.key)), v.record.node_id);
    const tampered = { ...v.record, budget: { duty_pct: 25, max_threads: 1 } };
    assert.equal((await LN.verifyNodeRecord(tampered)).ok, false, `${v.name} tampered`);
  }
});

test('owner delegation (secp256k1 did:key owner) is verified, never signed here', async () => {
  const { record } = V.delegation;
  const nodeId = V.node_records[0].record.node_id;
  assert.deepEqual(await LN.verifyDelegation(record, { nodeId, now: record.not_before + 1 }), { ok: true });
  assert.equal((await LN.verifyDelegation(record, { nodeId: 'did:key:zOther', now: record.not_before + 1 })).ok, false);
  assert.equal((await LN.verifyDelegation(record, { nodeId, now: record.expires })).ok, false);
  assert.equal((await LN.verifyDelegation({ ...record, jobs: ['verify'] }, { nodeId, now: record.not_before + 1 })).ok, false);
  assert.equal(LN.decodeDidKey(record.owner).alg, 'secp256k1');
});

test('fresh identities: Ed25519 and the P-256 fallback sign verifiable records', async () => {
  for (const alg of ['ed25519', 'ecdsa-p256']) {
    const id = await LN.generateIdentity([alg]);
    assert.equal(id.alg, alg);
    assert.equal(id.keyPair.privateKey.extractable, false);
    assert.match(id.nodeId, alg === 'ed25519' ? /^did:key:z6Mk/ : /^did:key:zDna/);
    const rec = await LN.signRecord(id, { type: 'x', ns: LN.NS, node_id: id.nodeId, pubkey: { alg, key: LN.hex(id.pub) }, n: 1 });
    assert.deepEqual(await LN.verifyNodeRecord(rec), { ok: true });
  }
});

/* ------------------------------------------------ budget, pause, jobs */

test('duty budget keeps busy time at or under the duty cycle and clamps the slider', () => {
  const b = new LN.DutyBudget();
  assert.equal(b.dutyPct, 5); assert.equal(b.sliceMs, 10);
  let now = 0, busy = 0;
  for (let i = 0; i < 500; i++) {
    now += b.waitMs(now); assert.ok(b.ready(now));
    const ms = 2 + (i * 7919 % 13);             // 2..14 ms jobs
    now += ms; busy += ms; b.record(ms, now);
  }
  now += b.waitMs(now);
  assert.ok(busy / now <= 0.05 + 1e-9, `duty ${busy / now}`);
  for (const [inp, out] of [[30, 25], [25, 25], [0, 1], ['x', 5], [7.4, 7]]) { b.setDuty(inp); assert.equal(b.dutyPct, out); }
});

test('pause rules: data saver, battery, hidden > 5 min, user activity', () => {
  const s = { chargingOnly: true }, now = 10_000_000;
  const P = (env, st = s) => LN.pauseReason({ saveData: false, battery: null, hiddenSince: null, lastInput: null, ...env }, st, now);
  assert.equal(P({}), null);
  assert.equal(P({ saveData: true }), 'databesparing');
  assert.equal(P({ battery: { charging: false, level: 0.9 } }), 'niet-aan-lader');
  assert.equal(P({ battery: { charging: false, level: 0.9 } }, { chargingOnly: false }), null);
  assert.equal(P({ battery: { charging: false, level: 0.1 } }, { chargingOnly: false }), 'batterij-laag');
  assert.equal(P({ battery: { charging: true, level: 0.1 } }), null);
  assert.equal(P({ hiddenSince: now - LN.HIDDEN_PAUSE_MS - 1 }), 'verborgen');
  assert.equal(P({ hiddenSince: now - 1000 }), null);
  assert.equal(P({ lastInput: now - 1000 }), 'gebruiker-actief');
  assert.equal(P({ lastInput: now - LN.ACTIVE_MS - 1 }), null);
});

test('allowed jobs per state follow the state table and the current profile', () => {
  assert.deepEqual(LN.allowedJobs('profiel'), ['verify', 'relay', 'heartbeat']);
  assert.deepEqual(LN.allowedJobs('anoniem'), ['verify', 'relay']);
  assert.deepEqual(LN.allowedJobs('uit'), []);
  assert.deepEqual(LN.allowedJobs('profiel', { status: 'active', jobs: ['verify', 'heartbeat'] }), ['verify', 'heartbeat']);
  assert.deepEqual(LN.allowedJobs('profiel', { status: 'withdrawn', jobs: ['verify'] }), []);
  assert.equal(LN.stateOf(LN.defaultSettings(true)), 'profiel');
  assert.equal(LN.stateOf(LN.defaultSettings(false)), 'uit');
  assert.equal(LN.stateOf({ participate: true, shareProfile: false }), 'anoniem');
});

test('profile reads in plain Dutch', () => {
  const p = LN.profileBody({ identity: { nodeId: 'did:key:zX', alg: 'ed25519', pub: new Uint8Array(32) },
    settings: LN.defaultSettings(), platform: { brand: 'Google Chrome', platform: 'macOS' }, now: 1 });
  assert.equal(LN.describeProfile(p), 'Deze node: browser op macOS · alleen controleren · max 5 % CPU · alleen bij laden');
  assert.equal(p.kind, 'browser-light'); assert.equal(p.channel, 'web');
  assert.deepEqual(p.budget, { duty_pct: 5, max_threads: 1 });
  assert.deepEqual(p.schedule, { idle_only: true, charging_only: true });
});

/* -------------------------------------------------- node harness */

const FEED = 'http://feed.test/';
const RELAY = 'http://relay.test/api/relay/';

function net({ tamper = false } = {}) {
  const sent = [];
  const fetch = async (url, init = {}) => {
    if (url.startsWith(RELAY)) {
      const body = JSON.parse(init.body);
      sent.push({ ...body, record: LN.decode(new Uint8Array(Buffer.from(body.frame, 'base64'))) });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }
    if (url.startsWith(FEED)) {
      let text = readFileSync(new URL('lightnode_feed/' + url.slice(FEED.length), FIX), 'utf8');
      if (tamper && url.endsWith('.jsonl')) text = text.replace('"value":5000', '"value":5001');
      return new Response(text, { status: 200 });
    }
    return new Response('not found', { status: 404 });
  };
  return { fetch, sent };
}
function storage() { const m = new Map(); return { getItem: k => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)) }; }

function makeNode(o = {}) {
  const clock = o.clock || { t: 1_800_000_000_000 };
  const n = o.net || net();
  let ran = 0;
  const node = new LN.LightNode({
    relayUrl: RELAY, feedUrl: FEED, fetch: n.fetch, store: o.store || LN.memoryStore(),
    settingsStore: LN.localSettingsStore(o.storage || storage()), locks: o.locks ?? null, channel: o.channel ?? null,
    env: { get: () => ({ saveData: false, battery: { charging: true, level: 1 }, hiddenSince: null, lastInput: null, ...(o.env || {}) }),
      platform: () => ({ brand: 'unknown', platform: 'macOS' }) },
    idle: async () => ({ didTimeout: false, timeRemaining: () => 50 }),
    runJob: async job => { ran++; const t0 = performance.now(); const r = await LN.handleJob(job); r.ms = performance.now() - t0; return r; },
    setTimer: () => 0, clearTimer: () => {}, now: () => clock.t, defaultOn: o.defaultOn,
  });
  return { node, clock, sent: n.sent, ran: () => ran };
}
async function runUntilResult(h, max = 400) {
  const before = h.node.results.length;
  for (let i = 0; i < max && h.node.results.length === before; i++) { h.clock.t += 60_000; await h.node.tick(); }
  return h.node.results[0];
}
const ofType = (sent, type) => sent.filter(f => f.record.type === type);

test('default ON: profiled node publishes its signed profile and a heartbeat', async () => {
  const h = makeNode();
  await h.node.start();
  assert.equal(h.node.state, 'profiel');
  const [p] = ofType(h.sent, 'node-profile');
  assert.equal(p.mailbox, LN.MAILBOX);
  assert.equal(p.from, h.node.identity.nodeId);
  assert.equal(p.record.status, 'active');
  assert.equal(p.record.prev, null);
  assert.deepEqual(await LN.verifyNodeRecord(p.record), { ok: true });
  await h.node.tick();
  const hb = ofType(h.sent, 'node-heartbeat');
  assert.equal(hb.length, 1); assert.equal(hb[0].record.profile, h.node.profile.cid);
  await h.node.tick();                                      // < 5 min later: no second heartbeat
  assert.equal(ofType(h.sent, 'node-heartbeat').length, 1);
});

test('profiled node verifies the feed and publishes a signed attestation', async () => {
  const h = makeNode();
  await h.node.start();
  const r = await runUntilResult(h);
  assert.equal(r.ok, true, r.reason); assert.equal(r.scope, 'root'); assert.equal(r.records, V.feed_fixture.length);
  assert.equal(r.subject.root, V.feed_fixture.root);
  const [att] = ofType(h.sent, 'verify-attestation');
  assert.equal(att.record.ok, true); assert.equal(att.from, h.node.identity.nodeId);
  assert.deepEqual(await LN.verifyNodeRecord(att.record), { ok: true });
  assert.equal(att.record.profile, h.node.profile.cid);
  const fwd = h.sent.filter(f => f.mailbox === LN.HEADS_MAILBOX);
  assert.equal(fwd.length, 1); assert.equal(fwd[0].from, undefined);
});

test('a tampered record fails the Merkle check', async () => {
  const h = makeNode({ net: net({ tamper: true }) });
  await h.node.start();
  const r = await runUntilResult(h);
  assert.equal(r.ok, false); assert.match(r.reason, /Merkle/);
  assert.equal(h.sent.filter(f => f.mailbox === LN.HEADS_MAILBOX).length, 0);
});

test('profile changes are explicit: a new signed version with prev = old CID', async () => {
  const h = makeNode();
  await h.node.start();
  const first = h.node.profile.cid;
  await h.node.setDuty(10);
  const prof = ofType(h.sent, 'node-profile');
  assert.equal(prof.length, 2);
  assert.equal(prof[1].record.prev, first);
  assert.equal(prof[1].record.budget.duty_pct, 10);
  assert.equal(await LN.cid(prof[0].record), first);
  await h.node.setDuty(10);                                  // no change → no new version
  await h.node.dismissNotice();
  assert.equal(ofType(h.sent, 'node-profile').length, 2);
});

test('opt out of the profile (A→B): one withdrawn record, then anonymous verify/relay only', async () => {
  const h = makeNode();
  await h.node.start();
  await h.node.tick();                                       // one heartbeat while profiled
  assert.equal(ofType(h.sent, 'node-heartbeat').length, 1);
  const activeCid = h.node.profile.cid;
  await h.node.setShareProfile(false);
  assert.equal(h.node.state, 'anoniem');
  const last = ofType(h.sent, 'node-profile').at(-1);
  assert.equal(last.record.status, 'withdrawn'); assert.equal(last.record.prev, activeCid);
  assert.deepEqual(await LN.verifyNodeRecord(last.record), { ok: true });
  const n = h.sent.length;
  const r = await runUntilResult(h);
  assert.equal(r.ok, true);
  const after = h.sent.slice(n);
  assert.ok(after.length >= 1);
  for (const f of after) {                                   // only unattributed relays of third-party heads
    assert.equal(f.mailbox, LN.HEADS_MAILBOX); assert.equal(f.from, undefined);
    assert.equal(f.record.node_id, undefined);
  }
  h.clock.t += 60 * 60_000; await h.node.tick();
  assert.equal(ofType(h.sent, 'node-heartbeat').length, 1, 'no heartbeats after the opt-out');
});

test('participation off (A→C): final offline record, then no work at all', async () => {
  const h = makeNode();
  await h.node.start();
  await h.node.setParticipate(false);
  assert.equal(ofType(h.sent, 'node-profile').at(-1).record.status, 'offline');
  const n = h.sent.length, ran = h.ran();
  for (let i = 0; i < 5; i++) { h.clock.t += 10 * 60_000; await h.node.tick(); }
  assert.equal(h.sent.length, n); assert.equal(h.ran(), ran);
});

test('anonymous start never publishes anything that names the node', async () => {
  const st = storage();
  LN.localSettingsStore(st).save({ ...LN.defaultSettings(), shareProfile: false, noticeSeen: true });
  const h = makeNode({ storage: st });
  await h.node.start();
  await runUntilResult(h);
  assert.ok(h.sent.every(f => f.from === undefined && f.mailbox === LN.HEADS_MAILBOX));
});

test('data-default="off" overrides the default; a stored choice wins over it', async () => {
  const st = storage(), store = LN.memoryStore(), n = net();
  const common = { relayUrl: RELAY, feedUrl: FEED, fetch: n.fetch, store, settingsStore: LN.localSettingsStore(st), locks: null, channel: null,
    env: { get: () => ({}), platform: () => ({ platform: 'macOS' }) }, setTimer: () => 0, runJob: async () => assert.fail('no work when off') };
  const off = LN.autoStart({ default: 'off', badge: 'off' }, common);
  await off.start(); await off.tick();
  assert.equal(off.state, 'uit'); assert.equal(n.sent.length, 0);
  assert.equal(await store.get('identity'), undefined, 'no key is even generated while off');
  LN.localSettingsStore(st).save({ ...LN.defaultSettings(false), participate: true });
  const on = LN.autoStart({ default: 'off', badge: 'off' }, { ...common, runJob: LN.handleJob });
  assert.equal(on.state, 'profiel');
  await on.start();
});

test('relay that refuses → results stay local, retried later', async () => {
  const h = makeNode({ net: { sent: [], fetch: async (url, init) => url.startsWith(FEED) ? net().fetch(url, init) : new Response('nope', { status: 500 }) } });
  await h.node.start();
  assert.equal(h.node.relay.supported, false);
  const r = await runUntilResult(h);
  assert.equal(r.ok, true); assert.equal(r.attested, false);
});

test('reloads do not flood: profile re-send and heartbeat stay ≤ 1 per 5 min across page loads', async () => {
  const n = net(), store = LN.memoryStore(), st = storage(), clock = { t: 1_800_000_000_000 };
  const first = makeNode({ net: n, store, storage: st, clock });
  await first.node.start(); await first.node.tick(); first.node.stop();
  assert.equal(ofType(n.sent, 'node-profile').length, 1); assert.equal(ofType(n.sent, 'node-heartbeat').length, 1);
  clock.t += 60_000;                                          // page reload one minute later
  const second = makeNode({ net: n, store, storage: st, clock });
  await second.node.start(); await second.node.tick();
  assert.equal(second.node.identity.nodeId, first.node.identity.nodeId);
  assert.equal(ofType(n.sent, 'node-profile').length, 1); assert.equal(ofType(n.sent, 'node-heartbeat').length, 1);
  clock.t += LN.HEARTBEAT_MS; await second.node.tick();
  assert.equal(ofType(n.sent, 'node-heartbeat').length, 2);
  second.node.stop();
  clock.t += LN.HEARTBEAT_MS;                                 // a later start re-announces the same version once
  const third = makeNode({ net: n, store, storage: st, clock });
  await third.node.start();
  const prof = ofType(n.sent, 'node-profile');
  assert.equal(prof.length, 2); assert.equal(await LN.cid(prof[1].record), await LN.cid(prof[0].record));
});

test('a browser that cannot read big integers exactly never attests a false failure', async () => {
  const job = { op: 'leaves', lines: ['{"n":18446744073709551615}'] };
  const res = await LN.handleJob(job);
  assert.equal(res.bad, LN.JSON_SOURCE_TEXT ? -1 : 0);
  assert.equal(!!res.unsupported, !LN.JSON_SOURCE_TEXT);
});

/* -------------------------------------------------- leader election */

function fakeLocks() {
  const queue = []; let held = false;
  const grant = () => {
    if (held || !queue.length) return;
    held = true; const cb = queue.shift();
    Promise.resolve(cb({ name: LN.LOCK_NAME })).then(() => { held = false; grant(); });
  };
  return { request(name, cb) { queue.push(cb); queueMicrotask(grant); return Promise.resolve(); } };
}
function fakeBus() {
  const chans = [];
  return () => {
    const ls = [];
    const ch = { addEventListener: (_, fn) => ls.push(fn), postMessage: m => chans.filter(c => c !== ch).forEach(c => queueMicrotask(() => c._ls.forEach(fn => fn({ data: structuredClone(m) })))), _ls: ls };
    chans.push(ch); return ch;
  };
}
const flush = () => new Promise(r => setTimeout(r, 20));

test('one node per browser profile: one Web Lock leader, other tabs are viewers', async () => {
  const locks = fakeLocks(), bus = fakeBus(), st = storage(), store = LN.memoryStore(), clock = { t: 1_800_000_000_000 };
  const a = makeNode({ locks, channel: bus(), storage: st, store, clock });
  const b = makeNode({ locks, channel: bus(), storage: st, store, clock });
  await a.node.start(); await b.node.start(); await flush();
  assert.equal(a.node.role, 'leader'); assert.equal(b.node.role, 'viewer');
  assert.equal(ofType(a.sent, 'node-profile').length, 1); assert.equal(b.sent.length, 0);
  assert.equal(b.node.status().nodeId, a.node.identity.nodeId, 'viewer shows the leader status');
  await b.node.setDuty(12); await flush();                 // control from the viewer tab
  assert.equal(a.node.settings.dutyPct, 12);
  assert.equal(ofType(a.sent, 'node-profile').at(-1).record.budget.duty_pct, 12);
  a.node.stop(); await flush();                            // leader tab closes → hand-over
  assert.equal(b.node.role, 'leader');
  assert.equal(b.node.identity.nodeId, a.node.identity.nodeId, 'same profile, same node identity');
});
