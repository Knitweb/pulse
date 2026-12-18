// web/lightnode.js runs the whole cross-client conformance vector set (spec/vectors/).
// Run with: node --test tests/js/conformance.test.mjs
//
// tests/test_conformance_vectors.py runs the same files in Python; the format and the versioning
// rule are in spec/vectors/README.md. Every case is visited. A case that needs a capability this
// client does not have is not run on its accept path, and the full list of those is committed here
// (EXPECTED_SKIPS), so a case cannot drop out unnoticed. Such a case must still fail closed: the
// bytes are refused by decode, never half-decoded.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import * as LN from '../../web/lightnode.js';

const DIR = new URL('../../spec/vectors/', import.meta.url);
const released = readFileSync(new URL('RELEASED', DIR), 'utf8').split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));

// The capabilities this client has (spec/vectors/README.md). JS objects only have text keys.
const SUPPORTED = new Set([]);

// Cases skipped on their accept path because of a missing capability. Exact.
const EXPECTED_SKIPS = [
  'canonical/encode/map-bytes-keys',
  'canonical/encode/map-int-keys-order',
  'canonical/encode/map-mixed-key-types',
  'canonical/encode/rfc-map-int-keys',
];

/* ------------------------------------------------------------ tagged values */

const untag = v => {
  if (Array.isArray(v)) return v.map(untag);
  if (v && typeof v === 'object') {
    const keys = Object.keys(v);
    if (keys.length === 1 && keys[0].startsWith('$')) {
      const body = v[keys[0]];
      switch (keys[0]) {
        case '$bytes': return LN.unhex(body);
        case '$int': return BigInt(body);
        case '$utf16': return String.fromCharCode(...(body.match(/.{4}/g) || []).map(h => parseInt(h, 16)));
        case '$float': return { nan: NaN, inf: Infinity, '-inf': -Infinity }[body] ?? Number(body);
        case '$map': {
          const pairs = body.map(([k, x]) => [untag(k), untag(x)]);
          if (!pairs.every(([k]) => typeof k === 'string')) return new Map(pairs);   // not representable as a JS object
          const out = {};
          for (const [k, x] of pairs) Object.defineProperty(out, k, { value: x, enumerable: true, writable: true, configurable: true });
          return out;
        }
        default: throw new Error(`unknown tag ${keys[0]}`);
      }
    }
    const out = {};
    for (const k of keys) Object.defineProperty(out, k, { value: untag(v[k]), enumerable: true, writable: true, configurable: true });
    return out;
  }
  return v;
};

// The cbor of a case: hex, or {$repeat: {head, fill, count}} for input too big to write out.
const cborBytes = spec => {
  if (typeof spec === 'string') return LN.unhex(spec);
  const { head, fill, count } = spec.$repeat, h = LN.unhex(head), f = LN.unhex(fill);
  const out = new Uint8Array(h.length + f.length * count);
  out.set(h);
  for (let i = 0; i < count; i++) out.set(f, h.length + i * f.length);
  return out;
};
const accepted = c => c.expect === 'accept' || c.expect === 'accept-for-now';
const same = (a, b, what) => assert.equal(a, b, what);

/* ------------------------------------------------------------ one runner per op */

const RUN = {
  async encode(c, skip) {
    const value = untag(c.value), body = LN.unhex(c.cbor);
    if (skip) {                                  // fail closed: refuse, never half-decode
      assert.throws(() => LN.decode(body), LN.CanonicalError);
      assert.throws(() => LN.encode(value), LN.CanonicalError);
      return;
    }
    same(LN.hex(LN.encode(value)), c.cbor, 'encode');
    same(await LN.cid(value), c.cid, 'cid');
    assert.deepStrictEqual(LN.decode(body), value);
    same(LN.hex(LN.encode(LN.decode(body))), c.cbor, 'round trip');
  },
  async encode_reject(c) { assert.throws(() => LN.encode(untag(c.value)), LN.CanonicalError); },
  async decode_reject(c) { assert.throws(() => LN.decode(cborBytes(c.cbor)), LN.CanonicalError); },
  async decode_accept(c) {
    const body = cborBytes(c.cbor), value = LN.decode(body);
    const kind = value instanceof Uint8Array ? 'bytes' : typeof value === 'string' ? 'text' : Array.isArray(value) ? 'array' : 'map';
    same(kind, c.check.type, 'type');
    same(kind === 'map' ? Object.keys(value).length : value.length, c.check.length, 'length');
    assert.ok(Buffer.from(LN.encode(value)).equals(Buffer.from(body)), 'round trip');
  },
  async cid_of_bytes(c) {
    const digest = await LN.sha256(LN.unhex(c.bytes));
    same(LN.hex(digest), c.digest, 'digest');
    same(LN.cidFromDigest(digest), c.cid, 'cid');
  },
  async address(c) {
    if (accepted(c)) {
      same(LN.isCanonicalPubHex(c.pub), true);
      same(await LN.address(c.pub), c.address);
    } else {
      same(LN.isCanonicalPubHex(c.pub), false);
      await assert.rejects(LN.address(c.pub));
    }
  },
  async verify(c) {
    same(await LN.secp256k1Verify(c.pub, LN.unhex(c.msg), c.sig), accepted(c), 'verdict');
    if ('low_s' in c) same(LN.isLowS(c.sig), c.low_s, 'low_s');
  },
  async canonical_signature(c) {
    if (accepted(c)) {
      same(LN.canonicalSignature(c.sig), c.low);
      same(LN.isLowS(c.low), true);
    } else {
      assert.throws(() => LN.canonicalSignature(c.sig));
      same(LN.isLowS(c.sig), false);
    }
  },
  async ingest_signature(c) {   // protocol v2 (v4, KIP-0002): high-s refused for a new signature from the activation epoch
    same(await LN.signatureAccepted(c.pub, LN.unhex(c.msg), c.sig, {
      context: c.context, finalisedEpoch: c.finalised_epoch, activationEpoch: c.activation_epoch,
    }), accepted(c), 'verdict');
    if (c.context === 'historical') same(await LN.secp256k1Verify(c.pub, LN.unhex(c.msg), c.sig), accepted(c), 'history never depends on the epochs');
  },
  async node_record(c) {
    const record = untag(c.record);
    same((await LN.verifyNodeRecord(record)).ok, accepted(c), 'verdict');
    same(await LN.cid(record), c.cid, 'cid');
  },
  async check_record(c) {
    const got = await LN.checkRecord(untag(c.record), c.cid, c.author_pub, c.sig, c.author_field);
    assert.deepStrictEqual(got, { ok: accepted(c), reason: c.reason });
  },
  async attestation(c) {
    const record = untag(c.record);
    same(await LN.verifyRecord(record, c.author_pub, c.sig, c.author_field), accepted(c), 'verdict');
    if ('cid' in c) same(await LN.cid(record), c.cid, 'cid');
  },
  async cid_of_record(c) { same(await LN.cid(untag(c.record)), c.cid); },
  async vote_epochs(c) {
    const got = LN.voteEpochs(untag(c.record));
    assert.deepStrictEqual(got, c.epochs === null ? null : c.epochs.map(BigInt));
  },
  async slashable_offence(c) { same(LN.slashableOffence(untag(c.a), untag(c.b)), c.offence); },
  async vote_slashing(c) {
    same(await LN.verifyVoteSlashing(c.record), accepted(c), 'verdict');
    same(await LN.cid(c.record), c.cid, 'cid');
  },
  async finality_proof(c) {
    const got = await LN.verifyFinalityProof(untag(c.proof), { trustedSet: c.trusted_set, network: c.network, minEpoch: c.min_epoch });
    assert.deepStrictEqual([got.ok, got.reason], [accepted(c), c.reason]);
    if (accepted(c)) assert.deepStrictEqual([got.epoch, got.cid, got.kind], [c.epoch, c.cid, c.kind]);
  },
};

/* ------------------------------------------------------------ the sets */

// Every released version, in RELEASED order; a case with the same id in a later version replaces the earlier one.
const effective = new Map();
const manifests = {};
for (const version of released) {
  const dir = new URL(`${version}/`, DIR);
  const manifest = manifests[version] = JSON.parse(readFileSync(new URL('manifest.json', dir), 'utf8'));
  const files = readdirSync(dir).filter(f => f.endsWith('.json') && f !== 'manifest.json').sort();

  test(`${version}: manifest lists exactly the files, with their hashes and counts`, () => {
    assert.deepEqual(files, Object.keys(manifest.files).sort());
    for (const f of files) {
      const text = readFileSync(new URL(f, dir));
      same(createHash('sha256').update(text).digest('hex'), manifest.files[f].sha256, f);
      same(JSON.parse(text).cases.length, manifest.files[f].cases, f);
    }
  });
  for (const f of files) {
    for (const c of JSON.parse(readFileSync(new URL(f, dir), 'utf8')).cases) effective.set(c.id, { version, suite: c.id.split('/')[0], c });
  }
}

const suites = [...new Set([...effective.values()].map(e => e.suite))].sort();
const skipped = [];
let visited = 0;
for (const suite of suites) {
  const entries = [...effective.values()].filter(e => e.suite === suite);
  test(`${suite} (${entries.length} cases) agrees with the Python vectors`, async () => {
    const failures = [];
    for (const { version, c } of entries) {
      visited++;
      assert.ok(RUN[c.op], `no runner for op ${c.op}`);
      for (const r of c.requires || []) assert.ok(r in manifests[version].capabilities, `unknown capability ${r}`);
      const missing = (c.requires || []).filter(r => !SUPPORTED.has(r));
      if (missing.length) skipped.push(c.id);
      try { await RUN[c.op](c, missing.length > 0); } catch (e) { failures.push(`${c.id}: ${e.message.split('\n')[0]}`); }
    }
    assert.deepEqual(failures, []);
  });
}

test('every case was visited and the skipped cases are exactly the committed list', () => {
  same(visited, effective.size, 'cases visited');
  assert.deepEqual(skipped.sort(), EXPECTED_SKIPS);
});
