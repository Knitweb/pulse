/* Knitweb browser light node — zero-dependency ES module.
 *
 * Any open browser profile can act as one light node: it verifies signed
 * Knitweb data (canonical-CBOR CIDs, Merkle roots, secp256k1 feed heads) at a
 * small idle-only duty cycle, and — unless the user opts out of sharing — it
 * publishes a signed node profile and heartbeat to a relay. See
 * docs/LIGHTNODE.md for the design, the three states and the anti-farming rule.
 *
 *   <script type="module" src="/lightnode.js" data-lightnode
 *           data-relay="https://5mart.ml/api/relay/" data-default="on"></script>
 *
 * The module has no top-level DOM access, so lightnode-worker.js imports the
 * same verification code (one implementation, tested against canonical.py).
 */

export const VERSION = '0.1.0';
export const SOFTWARE = `knitweb-lightnode/${VERSION}`;
export const NS = 'knitweb-lightnode:v1';
export const FEED_NS = 'knit-feed:v1';            // knitweb.fabric.feed.NAMESPACE
export const LOCK_NAME = 'knitweb-lightnode';
export const CHANNEL_NAME = 'knitweb-lightnode';
export const MAILBOX = 'kw.lightnode';            // profiles, heartbeats, attestations
export const HEADS_MAILBOX = 'kw.feed.heads';     // relay job: verified third-party heads
export const DEFAULT_RELAY = 'https://5mart.ml/api/relay/';
export const DEFAULT_FEED = 'https://raw.githubusercontent.com/FinField/feed/main/ops/';
export const PERIOD_MS = 200;                     // 5 % of 200 ms = 10 ms work
export const DEFAULT_DUTY = 5;
export const MIN_DUTY = 1;
export const MAX_DUTY = 25;
export const MAX_THREADS = 1;
export const HEARTBEAT_MS = 5 * 60 * 1000;
export const HIDDEN_PAUSE_MS = 5 * 60 * 1000;
export const ACTIVE_MS = 20 * 1000;               // input this recent = user is active
export const RECHECK_MS = 30 * 60 * 1000;         // re-read the feed head
export const MAX_FEED_RECORDS = 20000;            // larger feeds: head signature only
export const MIN_IDLE_MS = 4;

export const STATE = Object.freeze({ PROFILED: 'profiel', ANON: 'anoniem', OFF: 'uit' });
// Job classes each state may run. The scheduler also intersects with the
// current profile's `jobs` (state A), so a profile can only narrow this.
export const JOBS = Object.freeze({
  profiel: Object.freeze(['verify', 'relay', 'heartbeat']),
  anoniem: Object.freeze(['verify', 'relay']),
  uit: Object.freeze([]),
});

const subtle = globalThis.crypto.subtle;
const te = new TextEncoder();
const td = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });   // ignoreBOM: keep a leading U+FEFF, as canonical.py does

/* ------------------------------------------------------------------ bytes */

export const hex = b => Array.from(b instanceof Uint8Array ? b : new Uint8Array(b),
  x => x.toString(16).padStart(2, '0')).join('');
export function unhex(s) {
  if (typeof s !== 'string' || s.length % 2 || /[^0-9a-f]/i.test(s)) throw new Error('bad hex');
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}
export function concat(parts) {
  let n = 0; for (const p of parts) n += p.length;
  const out = new Uint8Array(n); let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
function cmpBytes(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}
const b64 = bytes => { let s = ''; for (const x of bytes) s += String.fromCharCode(x); return btoa(s); };

/* ---------------------------------------- canonical CBOR (canonical.py twin)
 * Deterministic CBOR subset: shortest-form ints, byte/text strings, arrays,
 * maps sorted by encoded-key bytes, true/false/null. Floats are rejected.
 * JS numbers must be safe integers; use BigInt for the 64-bit range. */

export class CanonicalError extends Error {}
// Decode limits, the same numbers and boundaries as canonical.py. They refuse input only (encode and
// every value within them are unchanged): nesting depth, bytes in one string, items in one array or
// map, and objects in one buffer. spec/vectors/v2 pins each boundary.
const MAX_DEPTH = 64;
const MAX_STRING_LEN = 1_048_576;
const MAX_ARRAY_LEN = 4_000_000;
const MAX_ITEMS = 1_048_576;
// TextEncoder writes a lone surrogate as U+FFFD, so two different strings would share one encoding
// (and one CID). canonical.py refuses them: so do we.
const SURROGATE = /[\ud800-\udfff]/;
function wellFormed(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xdc00 && c <= 0xdfff) return false;
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) return false;
      i++;
    }
  }
  return true;
}
const U64 = 1n << 64n;

function cborHead(major, n) {
  const mt = major << 5;
  if (typeof n === 'bigint') {
    if (n < 0x100000000n) n = Number(n);
    else { const b = new Uint8Array(9); b[0] = mt | 27; new DataView(b.buffer).setBigUint64(1, n); return b; }
  }
  if (n < 24) return Uint8Array.of(mt | n);
  if (n < 0x100) return Uint8Array.of(mt | 24, n);
  if (n < 0x10000) return Uint8Array.of(mt | 25, n >> 8, n & 0xff);
  if (n < 0x100000000) { const b = new Uint8Array(5); b[0] = mt | 26; new DataView(b.buffer).setUint32(1, n); return b; }
  const b = new Uint8Array(9); b[0] = mt | 27; new DataView(b.buffer).setBigUint64(1, BigInt(n)); return b;
}

function enc(v, depth) {
  if (depth > MAX_DEPTH) throw new CanonicalError('value nests deeper than MAX_DEPTH');
  if (v === null) return Uint8Array.of(0xf6);
  if (v === true) return Uint8Array.of(0xf5);
  if (v === false) return Uint8Array.of(0xf4);
  if (typeof v === 'number') {
    if (!Number.isInteger(v)) throw new CanonicalError('floats are forbidden in canonical encoding');
    if (!Number.isSafeInteger(v)) throw new CanonicalError('integer beyond 2^53: pass a BigInt');
    return v >= 0 ? cborHead(0, v) : cborHead(1, -1 - v);
  }
  if (typeof v === 'bigint') {
    if (v >= 0n) { if (v >= U64) throw new CanonicalError('integer too large for CBOR'); return cborHead(0, v); }
    const m = -1n - v; if (m >= U64) throw new CanonicalError('integer too large for CBOR');
    return cborHead(1, m);
  }
  if (typeof v === 'string') {
    if (SURROGATE.test(v) && !wellFormed(v)) throw new CanonicalError('text string is not valid Unicode (lone surrogate)');
    const b = te.encode(v); return concat([cborHead(3, b.length), b]);
  }
  if (v instanceof Uint8Array) return concat([cborHead(2, v.length), v]);
  if (Array.isArray(v)) return concat([cborHead(4, v.length), ...v.map(x => enc(x, depth + 1))]);
  if (typeof v === 'object') {
    const proto = Object.getPrototypeOf(v);
    if (proto !== Object.prototype && proto !== null) throw new CanonicalError('cannot encode ' + (proto?.constructor?.name || 'object'));
    const pairs = Object.keys(v).map(k => {
      if (v[k] === undefined) throw new CanonicalError(`undefined value for key ${k}`);
      return [enc(k, depth + 1), enc(v[k], depth + 1)];
    });
    pairs.sort((a, b) => cmpBytes(a[0], b[0]));
    return concat([cborHead(5, pairs.length), ...pairs.flat()]);
  }
  throw new CanonicalError('cannot canonically encode ' + typeof v);
}
export const encode = v => enc(v, 0);

/* Strict decoder: rejects non-minimal heads, unsorted/duplicate keys,
 * indefinite lengths, unknown simple values, trailing bytes and input past the limits above. */
export function decode(buf) {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let pos = 0;
  const len = minor => {
    if (minor < 24) return minor;
    const w = { 24: 1, 25: 2, 26: 4, 27: 8 }[minor];
    if (!w) throw new CanonicalError('unsupported minor value');
    if (pos + w > buf.length) throw new CanonicalError('truncated head');
    let n;
    if (w === 1) n = dv.getUint8(pos); else if (w === 2) n = dv.getUint16(pos);
    else if (w === 4) n = dv.getUint32(pos); else n = dv.getBigUint64(pos);
    pos += w;
    const min = { 1: 24, 2: 0x100, 4: 0x10000, 8: 0x100000000n }[w];
    if (n < min) throw new CanonicalError('non-minimal integer');
    if (typeof n === 'bigint' && n <= BigInt(Number.MAX_SAFE_INTEGER)) n = Number(n);
    return n;
  };
  let count = 0;
  const item = depth => {
    if (++count > MAX_ITEMS) throw new CanonicalError('input decodes more than MAX_ITEMS objects');
    if (depth > MAX_DEPTH) throw new CanonicalError('input nests deeper than MAX_DEPTH');
    if (pos >= buf.length) throw new CanonicalError('unexpected end of input');
    const ib = buf[pos++], major = ib >> 5, minor = ib & 31;
    if (major === 7) {
      if (minor === 20) return false; if (minor === 21) return true; if (minor === 22) return null;
      throw new CanonicalError('unsupported simple value');
    }
    const n = len(minor);
    if (major === 0) return n;
    if (major === 1) return typeof n === 'bigint' ? -1n - n : (n + 1 > Number.MAX_SAFE_INTEGER ? -1n - BigInt(n) : -1 - n);
    if (typeof n === 'bigint') throw new CanonicalError('length too large');
    if (major === 2 || major === 3) {
      if (n > MAX_STRING_LEN) throw new CanonicalError('string longer than MAX_STRING_LEN');
      if (pos + n > buf.length) throw new CanonicalError('truncated string');
      const s = buf.slice(pos, pos + n); pos += n;
      if (major === 2) return s;
      try { return td.decode(s); } catch { throw new CanonicalError('text string is not valid UTF-8'); }
    }
    if ((major === 4 || major === 5) && n > MAX_ARRAY_LEN) throw new CanonicalError('container longer than MAX_ARRAY_LEN');
    if (major === 4) { const out = []; for (let i = 0; i < n; i++) out.push(item(depth + 1)); return out; }
    if (major === 5) {
      const out = {}; let prev = null;
      for (let i = 0; i < n; i++) {
        const k0 = pos, k = item(depth + 1), kb = buf.subarray(k0, pos);
        if (typeof k !== 'string') throw new CanonicalError('only text map keys are supported in JS');
        if (prev && cmpBytes(kb, prev) <= 0) throw new CanonicalError(cmpBytes(kb, prev) === 0 ? 'duplicate map key' : 'map keys not in canonical order');
        prev = kb;
        // defineProperty, not out[k] = ...: a "__proto__" key must stay a key (assignment would set the prototype or be dropped)
        Object.defineProperty(out, k, { value: item(depth + 1), enumerable: true, writable: true, configurable: true });
      }
      return out;
    }
    throw new CanonicalError('unsupported major type');
  };
  const v = item(0);
  if (pos !== buf.length) throw new CanonicalError('trailing bytes after decode');
  return v;
}

/* JSON → value with exact integers: large ints become BigInt, and a number
 * written with a fraction/exponent is refused (Python reads it as a float,
 * which canonical.py rejects). Needs the reviver `context` (Chrome 114+,
 * Node 21+); older engines fall back to plain JSON.parse. */
export const JSON_SOURCE_TEXT = (() => {
  let ok = false;
  try { JSON.parse('1', (k, v, c) => { ok = typeof c?.source === 'string'; return v; }); } catch { /* old engine */ }
  return ok;
})();
export function parseJsonExact(text) {
  return JSON.parse(text, function (k, v, ctx) {
    if (typeof v !== 'number' || !ctx || typeof ctx.source !== 'string') return v;
    if (/[.eE]/.test(ctx.source)) throw new CanonicalError('float in record');
    return Number.isSafeInteger(v) ? v : BigInt(ctx.source);
  });
}

/* --------------------------------------------- hashes, CIDv1, base32/58 */

export async function sha256(bytes) { return new Uint8Array(await subtle.digest('SHA-256', bytes)); }

const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
export function base32(bytes) {
  let bits = 0, val = 0, out = '';
  for (const x of bytes) {
    val = (val << 8) | x; bits += 8;
    while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
    val &= (1 << bits) - 1;
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}
/* CIDv1 · dag-cbor (0x71) · sha2-256 (0x12) · multibase base32 ("b"). The
 * digest is SHA-256 of the canonical bytes — the same digest as a feed leaf. */
export const cidFromDigest = d => 'b' + base32(concat([Uint8Array.of(0x01, 0x71, 0x12, 32), d]));
export async function cid(value) { return cidFromDigest(await sha256(encode(value))); }

export async function merkleRoot(leaves) {             // crypto.merkle_root twin
  if (!leaves.length) return sha256(new Uint8Array(0));
  let level = leaves.slice();
  while (level.length > 1) {
    if (level.length % 2) level.push(level[level.length - 1]);
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(await sha256(concat([level[i], level[i + 1]])));
    level = next;
  }
  return level[0];
}

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export function base58(bytes) {
  let n = 0n; for (const x of bytes) n = (n << 8n) | BigInt(x);
  let out = ''; while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
  for (const x of bytes) { if (x !== 0) break; out = '1' + out; }
  return out;
}
export function unbase58(s) {
  let n = 0n;
  for (const c of s) { const i = B58.indexOf(c); if (i < 0) throw new Error('bad base58'); n = n * 58n + BigInt(i); }
  const out = []; while (n > 0n) { out.unshift(Number(n & 255n)); n >>= 8n; }
  for (const c of s) { if (c !== '1') break; out.unshift(0); }
  return Uint8Array.from(out);
}

/* -------------------------------------------- secp256k1 ECDSA (verify only)
 * Every value-path signature in Knitweb is secp256k1 + SHA-256 over canonical
 * bytes, DER-encoded (knitweb.core.crypto). WebCrypto has no secp256k1, so this
 * is a small BigInt verifier: Jacobian coordinates, Shamir's trick. */

const P = (1n << 256n) - (1n << 32n) - 977n;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n, 1n];
const md = (a, m = P) => { const r = a % m; return r < 0n ? r + m : r; };
function powmod(b, e, m) { let r = 1n; b = md(b, m); while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; } return r; }
function inv(a, m) {
  let [r0, r1, s0, s1] = [md(a, m), m, 1n, 0n];
  while (r1) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; }
  if (r0 !== 1n) throw new Error('not invertible');
  return md(s0, m);
}
const INF = [0n, 1n, 0n];
function jdbl([X, Y, Z]) {
  if (Z === 0n || Y === 0n) return INF;
  const YY = Y * Y % P, S = 4n * X * YY % P, M = 3n * X * X % P;
  const X3 = md(M * M - 2n * S);
  return [X3, md(M * (S - X3) - 8n * YY * YY), 2n * Y * Z % P];
}
function jadd(p, q) {
  if (p[2] === 0n) return q; if (q[2] === 0n) return p;
  const [X1, Y1, Z1] = p, [X2, Y2, Z2] = q;
  const Z1Z1 = Z1 * Z1 % P, Z2Z2 = Z2 * Z2 % P;
  const U1 = X1 * Z2Z2 % P, U2 = X2 * Z1Z1 % P;
  const S1 = Y1 * Z2 % P * Z2Z2 % P, S2 = Y2 * Z1 % P * Z1Z1 % P;
  if (U1 === U2) return S1 === S2 ? jdbl(p) : INF;
  const H = md(U2 - U1), R = md(S2 - S1), HH = H * H % P, HHH = H * HH % P, V = U1 * HH % P;
  const X3 = md(R * R - HHH - 2n * V);
  return [X3, md(R * (V - X3) - S1 * HHH), H * Z1 % P * Z2 % P];
}
function pointFromBytes(b) {
  if (b.length === 33 && (b[0] === 2 || b[0] === 3)) {
    const x = BigInt('0x' + hex(b.subarray(1)));
    if (x >= P) return null;
    const y2 = md(x * x % P * x + 7n);
    let y = powmod(y2, (P + 1n) / 4n, P);
    if (y * y % P !== y2) return null;
    if (Number(y & 1n) !== (b[0] & 1)) y = P - y;
    return [x, y, 1n];
  }
  if (b.length === 65 && b[0] === 4) {
    const x = BigInt('0x' + hex(b.subarray(1, 33))), y = BigInt('0x' + hex(b.subarray(33)));
    if (x >= P || y >= P || md(y * y - x * x * x - 7n) !== 0n) return null;
    return [x, y, 1n];
  }
  return null;
}
function parseDer(sig) {
  // SEQUENCE { INTEGER r, INTEGER s }, short-form lengths (≤ 72 bytes total)
  if (sig.length < 8 || sig.length > 72 || sig[0] !== 0x30 || sig[1] !== sig.length - 2) return null;
  let i = 2; const ints = [];
  for (let k = 0; k < 2; k++) {
    if (sig[i] !== 0x02) return null;
    const l = sig[i + 1]; if (l === 0 || l > 33 || i + 2 + l > sig.length) return null;
    const body = sig.subarray(i + 2, i + 2 + l);
    if (body[0] & 0x80) return null;                                  // negative
    if (l > 1 && body[0] === 0 && !(body[1] & 0x80)) return null;     // non-minimal
    ints.push(BigInt('0x' + hex(body))); i += 2 + l;
  }
  return i === sig.length ? ints : null;
}
/** Verify a DER ECDSA signature over a 32-byte SHA-256 digest. */
export function secp256k1VerifyDigest(pub, digest, der) {
  const Q = pointFromBytes(pub); const rs = parseDer(der);
  if (!Q || !rs || digest.length !== 32) return false;
  const [r, s] = rs;
  if (r < 1n || r >= N || s < 1n || s >= N) return false;
  const e = BigInt('0x' + hex(digest)) % N, w = inv(s, N);
  const u1 = e * w % N, u2 = r * w % N;
  const GQ = jadd(G, Q);
  let R = INF;
  for (let i = 255n; i >= 0n; i--) {
    R = jdbl(R);
    const a = (u1 >> i) & 1n, b = (u2 >> i) & 1n;
    if (a && b) R = jadd(R, GQ); else if (a) R = jadd(R, G); else if (b) R = jadd(R, Q);
  }
  if (R[2] === 0n) return false;
  const zi = inv(R[2], P);
  return md(R[0] * zi % P * zi % P, N) === r;
}
// One notation per key and signature, as in knitweb.core.crypto: a 33-byte
// compressed point and DER bytes, both lowercase hex without whitespace.
const PUBKEY_HEX = /^0[23][0-9a-f]{64}$/;
const SIG_HEX = /^(?:[0-9a-f]{2})+$/;
/** knitweb.core.crypto.verify twin: hex pubkey, message bytes, hex DER signature.
 * Other spellings of the same key or signature (upper case, whitespace,
 * uncompressed) return false, exactly like crypto.verify. */
export async function secp256k1Verify(pubHex, msg, sigHex) {
  if (typeof pubHex !== 'string' || !PUBKEY_HEX.test(pubHex)) return false;
  if (typeof sigHex !== 'string' || !SIG_HEX.test(sigHex)) return false;
  try { return secp256k1VerifyDigest(unhex(pubHex), await sha256(msg), unhex(sigHex)); }
  catch { return false; }
}
/** A signed feed head {feed, root, length, fork, sig} (knitweb.fabric.feed.FeedHead.verify). */
export const feedHeadSignable = h => encode({ ns: FEED_NS, feed: h.feed, root: h.root, length: h.length, fork: h.fork });

/* ------------------------------ signatures, records and votes (verify only)
 * Twins of knitweb.core.crypto (address, canonical_signature, is_low_s),
 * knitweb.fabric.attest (verify_record, check_record) and
 * knitweb.fabric.equivocation (vote_epochs, debit_slot, slashable_offence,
 * verify_vote_slashing). spec/vectors/ pins every one of them against Python.
 * Nothing here signs. Evidence that needs re-execution (false work, false
 * attestation) is never verified here: verifyVoteSlashing returns false. */

const HALF_N = N >> 1n;
const derInt = x => {
  let h = x.toString(16); if (h.length % 2) h = '0' + h;
  let b = unhex(h); if (b[0] & 0x80) b = concat([Uint8Array.of(0), b]);
  return concat([Uint8Array.of(2, b.length), b]);
};
const derSig = (r, s) => { const body = concat([derInt(r), derInt(s)]); return concat([Uint8Array.of(0x30, body.length), body]); };

export const isCanonicalPubHex = s => typeof s === 'string' && PUBKEY_HEX.test(s);
/** crypto.address: "pls1" + base32(scheme 0 || sha256(sha256(pub))[:20]). Throws on a non-canonical key. */
export async function address(pubHex) {
  if (!isCanonicalPubHex(pubHex)) throw new Error('public key must be lowercase hex of a 33-byte compressed point');
  const fp = (await sha256(await sha256(unhex(pubHex)))).subarray(0, 20);
  return 'pls1' + base32(concat([Uint8Array.of(0), fp]));
}
/** crypto.canonical_signature: the low-s spelling of a DER signature; throws on anything else. */
export function canonicalSignature(sigHex) {
  if (typeof sigHex !== 'string' || !SIG_HEX.test(sigHex)) throw new Error('signature must be lowercase hex');
  const rs = parseDer(unhex(sigHex));
  if (!rs) throw new Error('signature is not minimal DER');
  const [r, s] = rs;
  if (r < 1n || r >= N || s < 1n || s >= N) throw new Error('signature scalars out of range');
  return s > HALF_N ? hex(derSig(r, N - s)) : sigHex;
}
/** crypto.is_low_s */
export function isLowS(sigHex) {
  try { return canonicalSignature(sigHex) === sigHex; } catch { return false; }
}

const isRecord = v => v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Uint8Array) && !(v instanceof Map);
const isInt = v => typeof v === 'bigint' || Number.isInteger(v);
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined;

/** attest.verify_record: the author field is the address of `authorPub` and `sig` verifies. Never throws. */
export async function verifyRecord(record, authorPub, sig, authorField = 'author') {
  if (!isRecord(record)) return false;
  let expected, message;
  try { expected = await address(authorPub); message = encode(record); } catch { return false; }
  if (own(record, authorField) !== expected) return false;
  return secp256k1Verify(authorPub, message, sig);
}
/** attest.check_record: {ok, reason}, the same reasons in the same order. Never throws. */
export async function checkRecord(record, expectedCid, authorPub, sig, authorField = 'author') {
  if (!isRecord(record)) return { ok: false, reason: 'record-not-a-dict' };
  let message;
  try { message = encode(record); } catch { return { ok: false, reason: 'non-canonical-record' }; }
  if (cidFromDigest(await sha256(message)) !== expectedCid) return { ok: false, reason: 'cid-mismatch' };
  let expected;
  try { expected = await address(authorPub); } catch { return { ok: false, reason: 'bad-author-pub' }; }
  if (own(record, authorField) !== expected) return { ok: false, reason: 'author-mismatch' };
  if (!await secp256k1Verify(authorPub, message, sig)) return { ok: false, reason: 'bad-signature' };
  return { ok: true, reason: 'ok' };
}

export const VOTE_KIND = 'checkpoint-vote';
export const DEBIT_KIND = 'knit-debit';
export const DOUBLE_VOTE = 'double-vote';
export const SURROUND_VOTE = 'surround-vote';
export const DOUBLE_DEBIT = 'double-debit';
const sameKeys = (o, keys) => { const k = Object.keys(o); return k.length === keys.length && keys.every(x => k.includes(x)); };
const endpoint = (record, key) => {
  const end = own(record, key);
  if (!isRecord(end) || !sameKeys(end, ['epoch', 'cid'])) return null;
  if (!isInt(end.epoch) || end.epoch < 0 || typeof end.cid !== 'string' || !end.cid) return null;
  return BigInt(end.epoch);
};
/** equivocation.vote_epochs: [source_epoch, target_epoch] of a well-formed checkpoint-vote, else null. */
export function voteEpochs(record) {
  if (!isRecord(record) || record.kind !== VOTE_KIND) return null;
  if (!sameKeys(record, ['kind', 'network', 'source', 'target', 'witness'])) return null;
  if (!isInt(record.network) || typeof record.witness !== 'string') return null;
  const s = endpoint(record, 'source'), t = endpoint(record, 'target');
  return s === null || t === null ? null : [s, t];
}
/** equivocation.debit_slot: [from, network, from_nonce] of a well-formed knit-debit, else null. */
export function debitSlot(record) {
  if (!isRecord(record) || record.kind !== DEBIT_KIND) return null;
  if (!sameKeys(record, ['kind', 'knit', 'from', 'network', 'from_nonce', 'witness'])) return null;
  const { from, network, from_nonce: nonce, knit, witness } = record;
  if (typeof from !== 'string' || !isInt(network) || !isInt(nonce) || nonce < 0) return null;
  if (typeof knit !== 'string' || typeof witness !== 'string') return null;
  return [from, BigInt(network), BigInt(nonce)];
}
/** equivocation.slashable_offence: the offence two signed witness records prove, or null. */
export function slashableOffence(a, b) {
  const sa = debitSlot(a), sb = debitSlot(b);
  if (sa !== null && sb !== null) {
    const same = sa.every((x, i) => x === sb[i]) && a.witness === b.witness;
    return same && a.knit !== b.knit ? DOUBLE_DEBIT : null;
  }
  const ea = voteEpochs(a), eb = voteEpochs(b);
  if (ea === null || eb === null) return null;
  if (a.witness !== b.witness || BigInt(a.network) !== BigInt(b.network)) return null;
  if (hex(encode(a)) === hex(encode(b))) return null;
  const [s1, t1] = ea, [s2, t2] = eb;
  if (t1 === t2) return DOUBLE_VOTE;
  return (s1 < s2 && t2 < t1) || (s2 < s1 && t1 < t2) ? SURROUND_VOTE : null;
}
/** equivocation.verify_vote_slashing on the `vote-slashing` record: both signatures verify against
 * author_pub (author field "witness") and the records prove the named offence. */
export async function verifyVoteSlashing(ev) {
  if (!isRecord(ev) || ![DOUBLE_VOTE, SURROUND_VOTE, DOUBLE_DEBIT].includes(ev.offence)) return false;
  const { vote_a: a, vote_b: b, author_pub: pub } = ev;
  if (!isRecord(a) || !isRecord(b)) return false;
  if (!(await verifyRecord(a.record, pub, a.sig, 'witness') && await verifyRecord(b.record, pub, b.sig, 'witness'))) return false;
  return slashableOffence(a.record, b.record) === ev.offence;
}

/* ------------------------------ light-client finality proofs (#453)
 * Twin of knitweb.fabric.finality_proof.verify_proof: "this record or feed head is
 * final as of epoch E". The same checks run in the same order and give the same reason
 * codes; spec/vectors/v3 pins both. `trustedSet` is the witness-set id the client pins
 * (FinalityPolicy.set_id, printed by `pulse node`); it is never read from the proof.
 * Never throws: anything unexpected is 'malformed'. See docs/LIGHT_CLIENT.md. */

export const PROOF_KIND = 'finality-proof';
export const STATE_KIND = 'checkpoint-state';
const PROOF_FIELDS = ['kind', 'network', 'witnesses', 'quorum', 'checkpoint', 'child', 'votes', 'state', 'item', 'index', 'path'];
const CHECKPOINT_FIELDS = ['kind', 'epoch', 'parent', 'state'];
const HEAD_FIELDS = ['feed', 'root', 'length', 'fork', 'sig'];
const HASH_HEX = /^[0-9a-f]{64}$/;
const sortedKeys = list => Array.isArray(list) && list.length > 0 && list.every(isCanonicalPubHex)
  && list.every((k, i) => i === 0 || list[i - 1] < k);
/** Checkpoint.from_record(r).to_record() == r */
function checkpointOk(r) {
  if (!isRecord(r) || own(r, 'kind') !== 'checkpoint') return false;
  const keys = Object.keys(r);
  if (!CHECKPOINT_FIELDS.every(k => keys.includes(k))) return false;
  if (!keys.every(k => CHECKPOINT_FIELDS.includes(k) || k === 'witnesses')) return false;
  const { epoch, parent, state } = r;
  if (!isInt(epoch) || epoch < 0) return false;
  if ((BigInt(epoch) === 0n) !== (parent === null)) return false;
  if (parent !== null && (typeof parent !== 'string' || !parent)) return false;
  if (typeof state !== 'string' || !state) return false;
  return !keys.includes('witnesses') || sortedKeys(r.witnesses);
}
const merkleHeight = n => { let h = 0; while (n > 1n) { n = (n + 1n) / 2n; h++; } return h; };

async function finalityVerdict(proof, trustedSet, network, minEpoch) {
  const fail = reason => ({ ok: false, reason });
  if (!isRecord(proof) || !sameKeys(proof, PROOF_FIELDS) || proof.kind !== PROOF_KIND) return fail('malformed');
  const { witnesses: keys, quorum, checkpoint: cp, child, votes, state, item, index, path } = proof;
  if (!isInt(proof.network) || !isInt(quorum) || !sortedKeys(keys)) return fail('malformed');
  if (quorum < 1 || quorum > keys.length) return fail('malformed');
  if (!checkpointOk(cp) || !checkpointOk(child)) return fail('malformed');
  if (!isRecord(state) || !sameKeys(state, ['kind', 'root', 'length']) || state.kind !== STATE_KIND) return fail('malformed');
  if (typeof state.root !== 'string' || !HASH_HEX.test(state.root) || !isInt(state.length) || state.length < 0) return fail('malformed');
  if (!isInt(index) || !Array.isArray(path) || !path.every(h => typeof h === 'string' && HASH_HEX.test(h))) return fail('malformed');
  if (!Array.isArray(votes)) return fail('malformed');
  const itemBytes = encode(item);                     // throws CanonicalError: malformed

  if (BigInt(proof.network) !== BigInt(network)) return fail('wrong-network');
  if (await cid({ kind: 'witness-set', network, witnesses: keys, quorum }) !== trustedSet) return fail('untrusted-set');
  if (3n * BigInt(quorum) <= 2n * BigInt(keys.length)) return fail('weak-quorum');
  if ('witnesses' in cp || 'witnesses' in child) return fail('set-change');
  const cpCid = await cid(cp), childCid = await cid(child);
  if (child.parent !== cpCid || BigInt(child.epoch) !== BigInt(cp.epoch) + 1n) return fail('not-a-child');
  if (BigInt(cp.epoch) < BigInt(minEpoch)) return fail('stale');
  if (await cid(state) !== cp.state) return fail('state-mismatch');
  if (!isRecord(item)) return fail('not-a-record');

  const length = BigInt(state.length);
  let pos = BigInt(index), width = length;
  if (pos < 0n || pos >= length || path.length !== merkleHeight(length)) return fail('bad-path');
  let node = await sha256(itemBytes);
  for (const h of path) {
    const sibling = unhex(h);
    if (pos % 2n) node = await sha256(concat([sibling, node]));
    else {
      if (pos === width - 1n && hex(sibling) !== hex(node)) return fail('bad-path');
      node = await sha256(concat([node, sibling]));
    }
    pos /= 2n; width = (width + 1n) / 2n;
  }
  if (hex(node) !== state.root) return fail('bad-path');

  let kind = 'record';
  if (sameKeys(item, HEAD_FIELDS)) {
    kind = 'feed-head';
    const typed = typeof item.feed === 'string' && typeof item.root === 'string' && isInt(item.length)
      && isInt(item.fork) && typeof item.sig === 'string';
    if (!typed || !await secp256k1Verify(item.feed, feedHeadSignable(item), item.sig)) return fail('bad-feed-head');
  }

  let previous = null;
  for (const v of votes) {
    if (!Array.isArray(v) || v.length !== 2 || !v.every(x => typeof x === 'string')) return fail('bad-vote');
    if (!keys.includes(v[0]) || (previous !== null && v[0] <= previous)) return fail('bad-vote');
    previous = v[0];
  }
  if (votes.length < quorum) return fail('too-few-votes');
  for (const [pub, sig] of votes) {
    const vote = { kind: VOTE_KIND, network, source: { epoch: cp.epoch, cid: cpCid },
      target: { epoch: child.epoch, cid: childCid }, witness: await address(pub) };
    if (!await secp256k1Verify(pub, encode(vote), sig)) return fail('bad-signature');
  }
  return { ok: true, reason: 'ok', epoch: cp.epoch, cid: cidFromDigest(await sha256(itemBytes)), kind };
}
/** {ok, reason, epoch, cid, kind}: with ok, the item with CID `cid` is final as of `epoch`.
 * `minEpoch` is the freshness requirement: a proof final below it is 'stale'. */
export async function verifyFinalityProof(proof, { trustedSet, network = 1, minEpoch = 0 } = {}) {
  try { return await finalityVerdict(proof, trustedSet, network, minEpoch); }
  catch { return { ok: false, reason: 'malformed' }; }
}

/* --------------------------------------- worker job handler (shared code) */

export async function handleJob(job) {
  if (job.op === 'secp') return { ok: await secp256k1Verify(job.pub, job.msg, job.sig) };
  if (job.op === 'leaves') {                    // JSONL records → canonical SHA-256 (= CID digest)
    const out = new Uint8Array(job.lines.length * 32);
    for (let i = 0; i < job.lines.length; i++) {
      let d;
      try { d = await sha256(encode(parseJsonExact(job.lines[i]))); }
      catch (e) {
        const error = String(e.message || e);
        // Without JSON source-text access this engine cannot read >2^53 integers exactly:
        // that is a limit of the browser, not a fault in the record.
        return { digests: out.slice(0, i * 32), bad: i, error, unsupported: !JSON_SOURCE_TEXT && /beyond 2\^53/.test(error) };
      }
      out.set(d, i * 32);
    }
    return { digests: out, bad: -1 };
  }
  if (job.op === 'pairs') {                     // one Merkle level chunk
    const n = job.data.length / 64, out = new Uint8Array(n * 32);
    for (let i = 0; i < n; i++) out.set(await sha256(job.data.subarray(i * 64, i * 64 + 64)), i * 32);
    return { digests: out };
  }
  throw new Error('unknown job op ' + job.op);
}

/* ------------------------------------------------------ node identity */

export const ALGS = Object.freeze({
  ed25519: { gen: { name: 'Ed25519' }, sig: { name: 'Ed25519' }, imp: { name: 'Ed25519' }, codec: [0xed, 0x01] },
  'ecdsa-p256': { gen: { name: 'ECDSA', namedCurve: 'P-256' }, sig: { name: 'ECDSA', hash: 'SHA-256' },
    imp: { name: 'ECDSA', namedCurve: 'P-256' }, codec: [0x80, 0x24] },
});
const compressP256 = pub => concat([Uint8Array.of(2 + (pub[64] & 1)), pub.subarray(1, 33)]);

/** Node id = did:key of the node key (multicodec ed25519-pub / p256-pub). */
export function nodeIdFor(alg, pub) {
  const a = ALGS[alg]; if (!a) throw new Error('unknown alg ' + alg);
  const key = alg === 'ecdsa-p256' ? compressP256(pub) : pub;
  return 'did:key:z' + base58(concat([Uint8Array.from(a.codec), key]));
}
/** did:key → {alg, pub}; supports ed25519, secp256k1 (owner wallets) and p256. */
export function decodeDidKey(did) {
  if (typeof did !== 'string' || !did.startsWith('did:key:z')) throw new Error('not a did:key');
  const b = unbase58(did.slice(9));
  if (b[0] === 0xed && b[1] === 0x01 && b.length === 34) return { alg: 'ed25519', pub: b.subarray(2) };
  if (b[0] === 0xe7 && b[1] === 0x01 && b.length === 35) return { alg: 'secp256k1', pub: b.subarray(2) };
  if (b[0] === 0x80 && b[1] === 0x24 && b.length === 35) return { alg: 'ecdsa-p256', pub: b.subarray(2) };
  throw new Error('unsupported did:key codec');
}

/** New non-extractable key: Ed25519 where supported, else ECDSA P-256. */
export async function generateIdentity(prefer = ['ed25519', 'ecdsa-p256']) {
  for (const alg of prefer) {
    try {
      const keyPair = await subtle.generateKey(ALGS[alg].gen, false, ['sign', 'verify']);
      const pub = new Uint8Array(await subtle.exportKey('raw', keyPair.publicKey));
      return { alg, keyPair, pub, nodeId: nodeIdFor(alg, pub) };
    } catch { /* algorithm unsupported here: try the next */ }
  }
  throw new Error('no supported WebCrypto signature algorithm');
}

export function unsigned(rec) { const { sig, ...body } = rec; return body; }

/** Sign a record body; the signature covers canonical bytes of all other fields. */
export async function signRecord(identity, body) {
  const b = unsigned(body);
  const s = await subtle.sign(ALGS[identity.alg].sig, identity.keyPair.privateKey, encode(b));
  return { ...b, sig: hex(new Uint8Array(s)) };
}

/** Verify a light-node record: node_id must match pubkey, signature must hold. */
export async function verifyNodeRecord(rec) {
  try {
    const { alg, key } = rec.pubkey || {};
    if (!ALGS[alg]) return { ok: false, reason: 'unknown alg' };
    const pub = unhex(key);
    if (nodeIdFor(alg, pub) !== rec.node_id) return { ok: false, reason: 'node_id does not match pubkey' };
    const k = await subtle.importKey('raw', pub, ALGS[alg].imp, true, ['verify']);
    const ok = await subtle.verify(ALGS[alg].sig, k, unhex(rec.sig), encode(unsigned(rec)));
    return ok ? { ok: true } : { ok: false, reason: 'bad signature' };
  } catch (e) { return { ok: false, reason: String(e.message || e) }; }
}

/** Owner delegation: {type:'node-delegation', ns, owner: did:key, node_id, jobs,
 * not_before, expires, sig}. The OWNER signs it (secp256k1 → DER over SHA-256
 * like knitweb.core.crypto; ed25519 → raw). This module only verifies it. */
export async function verifyDelegation(rec, { nodeId = null, now = Date.now() } = {}) {
  try {
    if (rec.type !== 'node-delegation' || rec.ns !== NS) return { ok: false, reason: 'not a delegation' };
    if (nodeId && rec.node_id !== nodeId) return { ok: false, reason: 'delegation is for another node' };
    if (!(now >= rec.not_before && now < rec.expires)) return { ok: false, reason: 'delegation not valid now' };
    const { alg, pub } = decodeDidKey(rec.owner), msg = encode(unsigned(rec));
    let ok;
    if (alg === 'secp256k1') ok = await secp256k1Verify(hex(pub), msg, rec.sig);
    else if (alg === 'ed25519') {
      const k = await subtle.importKey('raw', pub, ALGS.ed25519.imp, true, ['verify']);
      ok = await subtle.verify(ALGS.ed25519.sig, k, unhex(rec.sig), msg);
    } else return { ok: false, reason: 'owner key type not supported' };
    return ok ? { ok: true } : { ok: false, reason: 'bad owner signature' };
  } catch (e) { return { ok: false, reason: String(e.message || e) }; }
}

/* ---------------------------------------------------- budget + pausing */

export function clampDuty(p) {
  p = Math.round(Number(p));
  return Number.isFinite(p) ? Math.min(MAX_DUTY, Math.max(MIN_DUTY, p)) : DEFAULT_DUTY;
}

/** Duty-cycle accounting: after a job of t ms, wait t·(100−d)/d ms, so
 * busy / (busy + wait) = d %. sliceMs is the target job size (10 ms at 5 %). */
export class DutyBudget {
  constructor({ dutyPct = DEFAULT_DUTY, periodMs = PERIOD_MS } = {}) {
    this.periodMs = periodMs; this.setDuty(dutyPct); this.nextAt = 0; this.busyMs = 0;
  }
  setDuty(p) { this.dutyPct = clampDuty(p); }
  get sliceMs() { return this.periodMs * this.dutyPct / 100; }
  ready(now) { return now >= this.nextAt; }
  waitMs(now) { return Math.max(0, this.nextAt - now); }
  record(workMs, now) {
    this.busyMs += workMs;
    this.nextAt = now + workMs * (100 - this.dutyPct) / this.dutyPct;
  }
}

export const PAUSE_TEXT = Object.freeze({
  databesparing: 'databesparing staat aan',
  'niet-aan-lader': 'niet aan de lader',
  'batterij-laag': 'batterij bijna leeg',
  verborgen: 'tab al 5 min verborgen (alleen heartbeat)',
  'gebruiker-actief': 'je bent bezig',
});

/** Why verification must wait right now, or null. Pure, for tests. */
export function pauseReason(env, settings, now) {
  if (env.saveData) return 'databesparing';
  if (env.battery && !env.battery.charging) {
    if (settings.chargingOnly) return 'niet-aan-lader';
    if (env.battery.level < 0.2) return 'batterij-laag';
  }
  if (env.hiddenSince != null && now - env.hiddenSince > HIDDEN_PAUSE_MS) return 'verborgen';
  if (env.lastInput != null && now - env.lastInput < ACTIVE_MS) return 'gebruiker-actief';
  return null;
}

/* ------------------------------------------------- settings + state model */

export const SETTINGS_KEY = 'knitweb-lightnode:settings';
export function defaultSettings(defaultOn = true) {
  return { participate: !!defaultOn, shareProfile: true, dutyPct: DEFAULT_DUTY, chargingOnly: true, noticeSeen: false };
}
export function stateOf(s) { return !s.participate ? STATE.OFF : s.shareProfile ? STATE.PROFILED : STATE.ANON; }

/** Job classes the scheduler may assign now: state rules ∩ current profile. */
export function allowedJobs(state, profile = null) {
  const base = JOBS[state] || [];
  if (state !== STATE.PROFILED || !profile) return base;
  if (profile.status !== 'active') return [];
  return base.filter(j => profile.jobs.includes(j));
}

export function localSettingsStore(storage = globalThis.localStorage) {
  return {
    load() { try { const s = storage?.getItem(SETTINGS_KEY); return s ? JSON.parse(s) : null; } catch { return null; } },
    save(s) { try { storage?.setItem(SETTINGS_KEY, JSON.stringify(s)); } catch { /* private mode */ } },
  };
}

/* --------------------------------------------------------- node profile */

/** Coarse platform only: UA-CH brand/platform, else navigator.platform family. */
export function coarsePlatform(nav = globalThis.navigator) {
  const uad = nav?.userAgentData;
  const brand = uad?.brands?.map(b => b.brand).find(b => !/not.?a.?brand|chromium/i.test(b)) || 'unknown';
  let platform = uad?.platform || '';
  if (!platform) {
    const p = String(nav?.platform || '');
    platform = /^Mac/.test(p) ? 'macOS' : /^Win/.test(p) ? 'Windows' : /iPhone|iPad|iPod/.test(p) ? 'iOS'
      : /Android/.test(p) ? 'Android' : /Linux/.test(p) ? 'Linux' : 'unknown';
  }
  return { brand, platform };
}

export function profileBody({ identity, settings, platform, delegation = null, prev = null, status = 'active', now }) {
  return {
    type: 'node-profile', ns: NS, version: 1,
    node_id: identity.nodeId, pubkey: { alg: identity.alg, key: hex(identity.pub) },
    delegation, kind: 'browser-light', platform, channel: 'web',
    jobs: [...JOBS.profiel],
    budget: { duty_pct: clampDuty(settings.dutyPct), max_threads: MAX_THREADS },
    schedule: { idle_only: true, charging_only: !!settings.chargingOnly },
    software: SOFTWARE, status, prev, created_at: Math.floor(now),
  };
}
/** Same profile content (ignoring created_at, prev, sig)? */
export function sameProfile(a, b) {
  if (!a || !b) return false;
  const strip = r => { const { created_at, prev, sig, ...rest } = r; return hex(encode(rest)); };
  return strip(a) === strip(b);
}

/** "Deze node: browser op macOS · alleen controleren · max 5 % CPU · alleen bij laden"
 * (forwarding verified data counts as checking work; heartbeats are not work). */
export function describeProfile(p) {
  const os = p.platform?.platform && p.platform.platform !== 'unknown' ? p.platform.platform : 'onbekend platform';
  const work = (p.jobs || []).some(j => j === 'verify' || j === 'relay') ? 'alleen controleren' : 'geen werk';
  const parts = [`Deze node: browser op ${os}`, work, `max ${p.budget.duty_pct} % CPU`,
    p.schedule.charging_only ? 'alleen bij laden' : null];
  return parts.filter(Boolean).join(' · ');
}

/* ----------------------------------------------------------- persistence */

export function memoryStore() {
  const m = new Map();
  return { async get(k) { return m.get(k); }, async set(k, v) { m.set(k, v); } };
}
/** IndexedDB key-value store (CryptoKey objects are structured-cloneable). */
export function idbStore(name = 'knitweb-lightnode') {
  let dbp = null;
  const db = () => dbp || (dbp = new Promise((res, rej) => {
    const r = indexedDB.open(name, 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  }));
  const tx = async (mode, fn) => {
    const d = await db();
    return new Promise((res, rej) => {
      const t = d.transaction('kv', mode), req = fn(t.objectStore('kv'));
      t.oncomplete = () => res(req.result); t.onerror = () => rej(t.error);
    });
  };
  return { get: k => tx('readonly', s => s.get(k)), set: (k, v) => tx('readwrite', s => s.put(v, k)) };
}

/* ------------------------------------------------------------- relay I/O */

/** Pulse mailbox relay client (POST send; never fetch — fetch drains queues
 * that belong to other nodes). `supported` is learned from the first send. */
export class RelayClient {
  constructor(base, { fetch: f } = {}) {
    this.base = base ? String(base).replace(/\/?$/, '/') : null;
    this.f = f || globalThis.fetch?.bind(globalThis);
    this.supported = null; this.retryAt = 0; this.sent = 0;
  }
  async send(mailbox, record, { from = null, now = Date.now() } = {}) {
    if (!this.base || !this.f) return false;
    if (this.supported === false && now < this.retryAt) return false;
    const body = { mailbox, rid: crypto.getRandomValues(new Uint32Array(1))[0] >>> 1, frame: b64(encode(record)) };
    if (from) body.from = from;
    let ok = false;
    try {
      const r = await this.f(this.base + 'send', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      ok = r.ok && (await r.json().catch(() => ({}))).ok === true;
    } catch { ok = false; }
    this.supported = ok; if (ok) this.sent++; else this.retryAt = now + 30 * 60 * 1000;
    return ok;
  }
}

/** Verifies one signed feed (head.json + MANIFEST.json + JSONL shards):
 * secp256k1 head signature, then per-record canonical SHA-256 (= the record's
 * CID digest = its Merkle leaf), then the Merkle root and length. */
export class FeedVerifier {
  constructor(base, { fetch: f, maxRecords = MAX_FEED_RECORDS } = {}) {
    this.base = String(base).replace(/\/?$/, '/');
    this.f = f || globalThis.fetch.bind(globalThis);
    this.maxRecords = maxRecords; this.phase = 'idle'; this.nextCheck = 0; this.lastRoot = null;
  }
  async getJson(path) { const r = await this.f(this.base + path, { cache: 'no-store' }); if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`); return r.json(); }
  /** Next job, {done: result} when a check just finished, or null when there
   * is nothing to do yet. Fetching happens here, outside the CPU budget. */
  async next(batch, now) {
    if (this.phase === 'idle') {
      if (now < this.nextCheck) return null;
      this.head = await this.getJson('head.json');
      const h = this.head;
      if (!/^[0-9a-f]{64}$/.test(h.root) || !Number.isSafeInteger(h.length) || !Number.isSafeInteger(h.fork)) throw new Error('malformed head');
      this.phase = 'head';
      return { cls: 'verify', op: 'secp', pub: h.feed, msg: feedHeadSignable(h), sig: h.sig };
    }
    if (this.phase === 'leaves') {
      while (!this.lines.length && this.shards.length) {
        const r = await this.f(this.base + this.shards.shift(), { cache: 'no-store' });
        if (!r.ok) throw new Error('shard HTTP ' + r.status);
        this.lines = (await r.text()).split('\n').filter(l => l.trim());
      }
      if (this.lines.length) return { cls: 'verify', op: 'leaves', lines: this.lines.splice(0, Math.max(1, batch)) };
      if (this.count !== this.head.length) return { done: this.finish({ ok: false, reason: `lengte ${this.count} ≠ ${this.head.length}` }) };
      if (this.count <= 1) return { done: this.finish(await this.rootResult()) };
      this.level = this.leafBuf.slice(0, this.count * 32); this.levelN = this.count; this.nextLevel = []; this.cursor = 0;
      this.phase = 'merkle';
    }
    if (this.phase === 'merkle') {
      if (this.cursor === 0 && this.levelN % 2) {          // duplicate the last node on odd levels
        const l = new Uint8Array((this.levelN + 1) * 32); l.set(this.level); l.set(this.level.subarray(-32), this.levelN * 32);
        this.level = l; this.levelN++;
      }
      const pairs = Math.max(1, batch), start = this.cursor * 64, end = Math.min(this.levelN * 32, start + pairs * 64);
      return { cls: 'verify', op: 'pairs', data: this.level.slice(start, end) };
    }
    return null;
  }
  /** Feed a job result back. Returns a finished result object, or null. */
  async apply(job, res) {
    if (res.error && !(job.op === 'leaves' && res.digests)) return this.finish({ ok: false, reason: res.error });
    if (job.op === 'secp') {
      if (!res.ok) return this.finish({ ok: false, reason: 'handtekening van de head klopt niet' });
      if (this.head.root === this.lastRoot) return this.finish({ ok: true, scope: 'root', cached: true });
      if (this.head.length > this.maxRecords) return this.finish({ ok: true, scope: 'head' });
      const m = await this.getJson('MANIFEST.json');
      this.shards = [...(m.shards || [])]; this.lines = []; this.count = 0;
      this.leafBuf = new Uint8Array(Math.max(1, this.head.length) * 32); this.phase = 'leaves';
      return null;
    }
    if (job.op === 'leaves') {
      const n = res.digests.length / 32;
      if (this.count + n > this.head.length) return this.finish({ ok: false, reason: 'meer records dan de head noemt' });
      this.leafBuf.set(res.digests, this.count * 32); this.count += n;
      if (res.bad >= 0 && res.unsupported) return this.finish({ ok: true, scope: 'head', reason: 'deze browser leest grote getallen niet exact; alleen de head-handtekening is gecontroleerd' });
      if (res.bad >= 0) return this.finish({ ok: false, reason: `record ${this.count} niet canoniek: ${res.error}` });
      if (!this.firstCid && n) this.firstCid = cidFromDigest(res.digests.subarray(0, 32));
      return null;
    }
    if (job.op === 'pairs') {
      this.nextLevel.push(res.digests); this.cursor += res.digests.length / 32;
      if (this.cursor * 2 >= this.levelN) {
        this.level = concat(this.nextLevel); this.levelN = this.level.length / 32; this.nextLevel = []; this.cursor = 0;
        if (this.levelN === 1) return this.finish(await this.rootResult());
      }
      return null;
    }
    return null;
  }
  async rootResult() {
    const root = this.count === 0 ? hex(await sha256(new Uint8Array(0))) : hex(this.level ? this.level.subarray(0, 32) : this.leafBuf.subarray(0, 32));
    return root === this.head.root ? { ok: true, scope: 'root' } : { ok: false, reason: 'Merkle-root klopt niet' };
  }
  finish(r) {
    const h = this.head || {};
    const out = { ...r, subject: { feed: h.feed, root: h.root, length: h.length, fork: h.fork }, records: this.count || 0, first_cid: this.firstCid || null };
    if (r.ok && r.scope === 'root') this.lastRoot = h.root;
    this.phase = 'idle'; this.level = this.leafBuf = this.lines = null; this.firstCid = null; this.count = 0;
    this.result = out;
    return out;
  }
  reset(now) { this.phase = 'idle'; this.nextCheck = now; }
}

/* ------------------------------------------------------- browser glue */

export function browserEnv() {
  const env = { battery: null, hiddenSince: null, lastInput: null };
  if (typeof document !== 'undefined') {
    if (document.hidden) env.hiddenSince = Date.now();
    document.addEventListener('visibilitychange', () => { env.hiddenSince = document.hidden ? Date.now() : null; });
    const mark = () => { env.lastInput = Date.now(); };
    for (const ev of ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart']) addEventListener(ev, mark, { passive: true, capture: true });
  }
  globalThis.navigator?.getBattery?.().then(b => { env.battery = b; }).catch(() => {});
  return {
    get: () => ({
      saveData: !!globalThis.navigator?.connection?.saveData,
      battery: env.battery ? { charging: env.battery.charging, level: env.battery.level } : null,
      hiddenSince: env.hiddenSince, lastInput: env.lastInput,
    }),
    platform: () => coarsePlatform(),
  };
}

export function idleWait(timeout = 2000) {
  return new Promise(res => (globalThis.requestIdleCallback
    ? requestIdleCallback(res, { timeout })
    : setTimeout(() => res({ didTimeout: false, timeRemaining: () => 10 }), 50)));   // Safari: no rIC
}

export function workerRunner(url) {
  let w = null, seq = 0; const pending = new Map();
  const run = job => {
    if (!w) {
      w = new Worker(url || new URL('./lightnode-worker.js', import.meta.url), { type: 'module' });
      w.onmessage = e => { const p = pending.get(e.data.id); pending.delete(e.data.id); p?.(e.data); };
      w.onerror = e => { for (const p of pending.values()) p({ error: e.message || 'worker error' }); pending.clear(); w?.terminate(); w = null; };
    }
    const id = ++seq;
    return new Promise(res => { pending.set(id, res); w.postMessage({ ...job, id }); });
  };
  run.terminate = () => { w?.terminate(); w = null; };
  return run;
}

/* ------------------------------------------------------------ LightNode */

export class LightNode {
  constructor(o = {}) {
    this.now = o.now || (() => Date.now());
    this.fetch = o.fetch || globalThis.fetch?.bind(globalThis);
    this.relay = new RelayClient(o.relayUrl === undefined ? DEFAULT_RELAY : o.relayUrl, { fetch: this.fetch });
    this.verifier = new FeedVerifier(o.feedUrl || DEFAULT_FEED, { fetch: this.fetch, maxRecords: o.maxRecords });
    this.store = o.store || (globalThis.indexedDB ? idbStore() : memoryStore());
    this.settingsStore = o.settingsStore || localSettingsStore();
    this.locks = 'locks' in o ? o.locks : globalThis.navigator?.locks;
    this.channel = 'channel' in o ? o.channel : (globalThis.BroadcastChannel ? new BroadcastChannel(CHANNEL_NAME) : null);
    this.env = o.env || browserEnv();
    this.idle = o.idle || idleWait;
    this.runJob = o.runJob || workerRunner(o.workerUrl);
    this.setTimer = o.setTimer || ((fn, ms) => setTimeout(fn, ms));
    this.clearTimer = o.clearTimer || (t => clearTimeout(t));
    this.settings = { ...defaultSettings(o.defaultOn !== false), ...(this.settingsStore.load() || {}) };
    this.budget = new DutyBudget({ dutyPct: this.settings.dutyPct });
    this.batch = 8; this.role = 'starting'; this.pause = null; this.results = []; this.outbox = [];
    this.stats = { jobs: 0, busyMs: 0, records: 0, published: 0 };
    this.identity = null; this.profile = null; this.lastHeartbeat = -Infinity; this.lastForwarded = null;
    this.listeners = new Set(); this.remote = null; this._timer = null; this._busy = false; this._stopped = false;
    this.channel?.addEventListener('message', e => this._onMessage(e.data));
  }

  get state() { return stateOf(this.settings); }
  on(fn) { this.listeners.add(fn); fn(this.status()); return () => this.listeners.delete(fn); }

  status() {
    if (this.role === 'viewer' && this.remote) return { ...this.remote, role: 'viewer' };
    return {
      role: this.role, state: this.state, pause: this.pause, dutyPct: this.settings.dutyPct,
      participate: this.settings.participate, shareProfile: this.settings.shareProfile,
      chargingOnly: this.settings.chargingOnly, noticeSeen: this.settings.noticeSeen,
      nodeId: this.identity?.nodeId || null, alg: this.identity?.alg || null,
      profile: this.profile?.record || null, profileCid: this.profile?.cid || null,
      profileText: describeProfile(this.profile?.record || this._draftProfile()),
      relay: this.relay.base ? this.relay.supported : 'none', jobs: allowedJobs(this.state, this.profile?.record),
      last: this.results[0] || null, stats: { ...this.stats },
    };
  }
  _draftProfile() {
    return { platform: this.env.platform?.() || { platform: 'unknown' }, jobs: [...JOBS.profiel],
      budget: { duty_pct: this.settings.dutyPct }, schedule: { idle_only: true, charging_only: this.settings.chargingOnly } };
  }
  _emit(force = false) {
    const s = this.status();
    for (const fn of this.listeners) { try { fn(s); } catch { /* UI errors stay local */ } }
    if (this.role !== 'leader' || !this.channel) return;
    const t = Date.now(), gap = t - (this._posted || 0);        // ≤ 1 status post per second, last one always lands
    if (force || gap > 1000) { this._posted = t; this.channel.postMessage({ type: 'status', status: s }); }
    else if (!this._trailing) this._trailing = setTimeout(() => { this._trailing = null; this._emit(true); }, 1000 - gap);
  }

  /** Elect one leader per browser profile (origin): the Web Lock holder works,
   * every other tab is a viewer fed over BroadcastChannel. */
  start() {
    if (this._started) return this._started;
    this._started = new Promise(resolve => {
      if (!this.locks) { this._lead().then(resolve); return; }       // no Web Locks: act alone
      this.role = 'viewer'; this._emit();
      this.channel?.postMessage({ type: 'hello' });
      this.locks.request(LOCK_NAME, () => new Promise(release => {
        this._release = release;
        this._lead().then(resolve);
      }));
      setTimeout(resolve, 0);
    });
    return this._started;
  }
  async _lead() {
    if (this._stopped) return;
    this.role = 'leader';
    this.settings = { ...this.settings, ...(this.settingsStore.load() || {}) };
    this.budget.setDuty(this.settings.dutyPct);
    if (this.state !== STATE.OFF) await this._loadIdentity();      // "uit" does nothing, not even keygen
    if (this.state === STATE.PROFILED) await this._publishProfile('active', { resend: true });
    this._emit(true);
    this._schedule(0);
  }
  stop() {
    this._stopped = true; if (this._timer) this.clearTimer(this._timer); this._timer = null;
    clearTimeout(this._trailing); this.runJob.terminate?.(); this._release?.(); this.role = 'stopped'; this._emit();
  }

  async _loadIdentity() {
    this.identity = await this.store.get('identity');
    if (!this.identity) { this.identity = await generateIdentity(); await this.store.set('identity', this.identity); }
    this.profile = (await this.store.get('profile')) || null;
    const d = await this.store.get('delegation');
    this.delegation = d?.record || null; this.delegationCid = d?.cid || null;
    this.sent = (await this.store.get('sent')) || {};           // survives reloads and tab hand-overs
    this.lastHeartbeat = this.sent.heartbeatAt ?? -Infinity;
  }
  async _markSent(patch) { this.sent = { ...(this.sent || {}), ...patch }; await this.store.set('sent', this.sent); }

  /** Link this node to an owner DID with an owner-signed delegation record.
   * Only verifies and references it (by CID) — owner keys never come here. */
  async attachDelegation(rec) {
    if (!this.identity) await this._loadIdentity();
    const v = await verifyDelegation(rec, { nodeId: this.identity.nodeId, now: this.now() });
    if (!v.ok) return v;
    this.delegation = rec; this.delegationCid = await cid(rec);
    await this.store.set('delegation', { record: rec, cid: this.delegationCid });
    if (this.role === 'leader' && this.state === STATE.PROFILED) {
      await this._send('profile', MAILBOX, rec, this.identity.nodeId);
      await this._publishProfile();
    }
    this._emit();
    return { ok: true, cid: this.delegationCid };
  }

  /* --- user controls (work from any tab; the leader applies them) --- */
  setParticipate(on) { return this.update({ participate: !!on, noticeSeen: true }); }
  setShareProfile(on) { return this.update({ shareProfile: !!on, noticeSeen: true }); }
  setDuty(p) { return this.update({ dutyPct: clampDuty(p) }); }
  setChargingOnly(on) { return this.update({ chargingOnly: !!on }); }
  dismissNotice() { return this.update({ noticeSeen: true }); }
  async update(patch) {
    const next = { ...this.settings, ...patch };
    this.settingsStore.save(next);
    if (this.role === 'leader' || this.role === 'starting' || this.role === 'stopped') return this._apply(next);
    this.settings = next;
    this.channel?.postMessage({ type: 'settings', settings: next });
    if (this.remote) this.remote = { ...this.remote, ...next };
    this._emit();
  }
  async _apply(next) {
    const before = this.state; this.settings = next; const after = this.state;
    this.budget.setDuty(next.dutyPct);
    if (this.role === 'leader' && after !== STATE.OFF && !this.identity) await this._loadIdentity();
    if (this.role === 'leader' && this.identity) {
      if (before === STATE.PROFILED && after === STATE.ANON) await this._publishProfile('withdrawn');
      else if (before === STATE.PROFILED && after === STATE.OFF) await this._publishProfile('offline');
      else if (after === STATE.PROFILED) await this._publishProfile();
    }
    if (after === STATE.OFF) { if (this._timer) this.clearTimer(this._timer); this._timer = null; this.runJob.terminate?.(); this.pause = null; }
    else if (before === STATE.OFF) { this.verifier.reset(this.now()); this._schedule(0); }
    this._emit(true);
  }
  _onMessage(m) {
    if (!m || typeof m !== 'object') return;
    if (m.type === 'status' && this.role === 'viewer') { this.remote = m.status; this.settings = { ...this.settings, ...pickSettings(m.status) }; this._emit(); }
    if (m.type === 'settings' && this.role === 'leader') this._apply({ ...this.settings, ...m.settings });
    if (m.type === 'hello' && this.role === 'leader') this._emit(true);
  }

  /* --- records --- */
  async _send(cls, mailbox, record, from) {
    if (!allowedJobs(this.state, this.profile?.record).includes(cls) && !(cls === 'profile' && this.identity)) return false;
    const ok = await this.relay.send(mailbox, record, { from, now: this.now() });
    this.outbox.unshift({ cls, mailbox, from: from || null, ok, record }); this.outbox.length = Math.min(this.outbox.length, 20);
    if (ok) this.stats.published++;
    return ok;
  }
  /** Mint a new signed profile version when content or status changes
   * (prev = CID of the previous version) and publish it at once. With
   * `resend` (node start), an unchanged version is re-sent only if it was not
   * sent in the last 5 minutes, so reloads and hand-overs do not flood. */
  async _publishProfile(status = 'active', { resend = false } = {}) {
    const cur = this.profile?.record || null;
    const body = profileBody({ identity: this.identity, settings: this.settings, platform: this.env.platform?.() || { brand: 'unknown', platform: 'unknown' },
      delegation: this.delegationCid || null, prev: this.profile?.cid || null, status, now: this.now() });
    if (sameProfile(cur, body)) {
      if (!resend) return false;                                     // nothing changed: no new version
      if (this.sent?.profileCid === this.profile.cid && this.now() - (this.sent.profileAt ?? -Infinity) < HEARTBEAT_MS) return false;
    } else {
      const record = await signRecord(this.identity, body);
      this.profile = { record, cid: await cid(record), history: [...(this.profile?.history || []), this.profile?.cid].filter(Boolean).slice(-50) };
      await this.store.set('profile', this.profile);
    }
    const ok = await this._send('profile', MAILBOX, this.profile.record, this.identity.nodeId);
    if (ok) await this._markSent({ profileCid: this.profile.cid, profileAt: this.now() });
    return ok;
  }
  _pubkey() { return { alg: this.identity.alg, key: hex(this.identity.pub) }; }
  async _maybeHeartbeat(now) {
    if (this.state !== STATE.PROFILED || now - this.lastHeartbeat < HEARTBEAT_MS) return;
    this.lastHeartbeat = now;
    await this._markSent({ heartbeatAt: now });
    const rec = await signRecord(this.identity, { type: 'node-heartbeat', ns: NS, node_id: this.identity.nodeId,
      pubkey: this._pubkey(), profile: this.profile?.cid || null, status: this.pause ? 'paused' : 'active', at: Math.floor(now) });
    await this._send('heartbeat', MAILBOX, rec, this.identity.nodeId);
  }
  async _onResult(r) {
    r.at = this.now(); this.results.unshift(r); this.results.length = Math.min(this.results.length, 20);
    this.verifier.nextCheck = this.now() + RECHECK_MS;
    // relay: forward a verified third-party head unchanged and unattributed
    if (r.fetchError) return;                       // nothing was verified: nothing to forward or attest
    const h = this.verifier.head;
    if (r.ok && !r.cached && h && h.root !== this.lastForwarded) {
      if (await this._send('relay', HEADS_MAILBOX, { feed: h.feed, root: h.root, length: h.length, fork: h.fork, sig: h.sig }, null)) this.lastForwarded = h.root;
    }
    // attestation: only with a published profile (state A); else stays local
    if (this.state === STATE.PROFILED && !r.cached && this.profile?.record.status === 'active') {
      const att = await signRecord(this.identity, { type: 'verify-attestation', ns: NS, node_id: this.identity.nodeId,
        pubkey: this._pubkey(), profile: this.profile.cid, subject: r.subject, scope: r.scope || null, ok: !!r.ok, reason: r.reason || null,
        records: r.records, at: Math.floor(r.at) });
      r.attested = await this._send('verify', MAILBOX, att, this.identity.nodeId);
    }
  }

  /* --- scheduler --- */
  _schedule(ms) {
    if (this._stopped || this.role !== 'leader' || this.state === STATE.OFF) return;
    if (this._timer) this.clearTimer(this._timer);
    this._timer = this.setTimer(() => { this._timer = null; this.tick(); }, Math.max(0, ms));
  }
  /** One scheduler step: heartbeat, pause checks, budget, idle, one job. */
  async tick() {
    if (this._busy || this.role !== 'leader' || this.state === STATE.OFF) return;
    this._busy = true;
    let wait = 5000;
    try {
      const now = this.now();
      this.pause = pauseReason(this.env.get(), this.settings, now);
      await this._maybeHeartbeat(now);
      if (this.pause) return;
      if (!this.budget.ready(now)) { wait = this.budget.waitMs(now); return; }
      if (!allowedJobs(this.state, this.profile?.record).includes('verify')) return;
      const dl = await this.idle(2000);
      if (!dl || dl.didTimeout || dl.timeRemaining() < MIN_IDLE_MS) { wait = 1000; return; }
      let job;
      try { job = await this.verifier.next(this.batch, this.now()); }
      catch (e) { await this._onResult(this.verifier.finish({ ok: false, fetchError: true, reason: 'ophalen mislukt: ' + (e.message || e) })); return; }
      if (!job) { wait = Math.min(60000, Math.max(1000, this.verifier.nextCheck - this.now())); return; }
      if (job.done) { await this._onResult(job.done); return; }
      if (!allowedJobs(this.state, this.profile?.record).includes(job.cls)) return;   // scheduler guard
      const t0 = this.now();
      const res = await this.runJob(job);
      const ms = typeof res.ms === 'number' ? res.ms : this.now() - t0;
      this.budget.record(ms, this.now());
      this.stats.jobs++; this.stats.busyMs += ms;
      if (job.op === 'leaves') this.stats.records += res.digests ? res.digests.length / 32 : 0;
      const slice = this.budget.sliceMs;          // aim each job at one slice
      this.batch = Math.max(1, Math.min(512, Math.round(this.batch * (ms > 0 ? Math.min(2, slice / ms) : 2))));
      let done;
      try { done = await this.verifier.apply(job, res); }
      catch (e) { done = this.verifier.finish({ ok: false, fetchError: true, reason: 'ophalen mislukt: ' + (e.message || e) }); }
      if (done) await this._onResult(done);
      wait = this.budget.waitMs(this.now());
    } finally {
      this._busy = false;
      this._emit();
      this._schedule(wait);
    }
  }
}
const pickSettings = s => ({ participate: s.participate, shareProfile: s.shareProfile,
  dutyPct: s.dutyPct, chargingOnly: s.chargingOnly, noticeSeen: s.noticeSeen });

/* ------------------------------------------------------------- badge UI */

const STATE_TEXT = { profiel: 'Actief · profiel gedeeld', anoniem: 'Actief · anoniem (geen profiel)', uit: 'Uit' };
export function badgeText(s) {
  let t = `Knitweb-node · ${STATE_TEXT[s.state]}`;
  if (s.state !== STATE.OFF && s.pause) t += ` · pauze: ${PAUSE_TEXT[s.pause] || s.pause}`;
  if (s.role === 'viewer') t += ' · (een andere tab rekent)';
  return t;
}

/** Small fixed badge with the two switches, the budget slider and limits. */
export function mountBadge(node, { target = document.body } = {}) {
  const host = document.createElement('div');
  host.id = 'knitweb-lightnode';
  const root = host.attachShadow({ mode: 'open' });
  root.innerHTML = `<style>
    :host{all:initial}
    .w{position:fixed;right:12px;bottom:12px;z-index:2147483000;font:12px/1.45 system-ui,-apple-system,sans-serif;color:#dfe7f3;max-width:360px}
    button.pill{all:unset;cursor:pointer;display:block;background:rgba(12,16,24,.9);border:1px solid rgba(120,140,180,.35);border-radius:16px;padding:6px 12px}
    button.pill:focus-visible{outline:2px solid #5fd0a5}
    .dot{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:6px;background:#888;vertical-align:1px}
    .on .dot{background:#5fd0a5}.anon .dot{background:#78a8ff}.paused .dot{background:#e0b050}
    .panel,.notice{background:rgba(12,16,24,.96);border:1px solid rgba(120,140,180,.35);border-radius:10px;padding:10px 12px;margin-bottom:8px}
    label{display:flex;align-items:center;gap:8px;margin:5px 0;cursor:pointer}
    small{color:#93a3bd}.row{display:flex;gap:8px;margin-top:8px}
    .row button{all:unset;cursor:pointer;padding:3px 10px;border-radius:7px;border:1px solid rgba(120,140,180,.45)}
    code{font:11px ui-monospace,Menlo,monospace;color:#93a3bd;word-break:break-all}
  </style><div class="w">
    <div class="notice" hidden role="status">Deze browser helpt mee als Knitweb-node: alleen controlewerk, max 5 % rekenkracht als je niets doet.
      <div class="row"><button data-a="off">Uitzetten</button><button data-a="ok">Oké</button></div></div>
    <div class="panel" hidden>
      <label><input type="checkbox" data-c="participate"> Meedoen als node</label>
      <label><input type="checkbox" data-c="share"> Profiel delen met het netwerk</label>
      <label><input type="checkbox" data-c="charging"> Alleen als de lader erin zit</label>
      <label>Budget <input type="range" min="${MIN_DUTY}" max="${MAX_DUTY}" step="1" data-c="duty"> <span data-o="duty"></span></label>
      <div data-o="profile"></div><small data-o="limits"></small><div><small data-o="last"></small></div><code data-o="id"></code>
    </div>
    <button class="pill" aria-expanded="false"><span class="dot"></span><span data-o="badge"></span></button></div>`;
  const $ = s => root.querySelector(s);
  const pill = $('button.pill'), panel = $('.panel'), notice = $('.notice');
  pill.onclick = () => { panel.hidden = !panel.hidden; pill.setAttribute('aria-expanded', String(!panel.hidden)); };
  $('[data-a=off]').onclick = () => node.setParticipate(false);
  $('[data-a=ok]').onclick = () => node.dismissNotice();
  $('[data-c=participate]').onchange = e => node.setParticipate(e.target.checked);
  $('[data-c=share]').onchange = e => node.setShareProfile(e.target.checked);
  $('[data-c=charging]').onchange = e => node.setChargingOnly(e.target.checked);
  const duty = $('[data-c=duty]');
  duty.oninput = () => { $('[data-o=duty]').textContent = duty.value + ' %'; };
  duty.onchange = () => node.setDuty(duty.value);                // a new profile version per change, not per input
  node.on(s => {
    pill.className = 'pill ' + (s.state === STATE.OFF ? 'off' : s.pause ? 'paused' : s.state === STATE.ANON ? 'anon' : 'on');
    $('[data-o=badge]').textContent = badgeText(s);
    notice.hidden = !!s.noticeSeen || s.state === STATE.OFF;
    $('[data-c=participate]').checked = s.state !== STATE.OFF;
    const share = $('[data-c=share]'); share.checked = s.state === STATE.PROFILED; share.disabled = s.state === STATE.OFF;
    $('[data-c=charging]').checked = !!s.chargingOnly;
    if (root.activeElement !== duty) { duty.value = s.dutyPct; $('[data-o=duty]').textContent = s.dutyPct + ' %'; }
    $('[data-o=profile]').textContent = s.state === STATE.PROFILED ? s.profileText : s.state === STATE.ANON
      ? 'Geen profiel gedeeld: deze node controleert en geeft door, zonder naam of beloning.' : 'Deze node doet niets.';
    $('[data-o=limits]').textContent = `Grenzen: max ${s.dutyPct} % CPU · ${MAX_THREADS} worker · alleen als je niets doet` +
      `${s.chargingOnly ? ' · alleen aan de lader' : ''} · pauze bij databesparing · na 5 min verborgen alleen heartbeat` +
      ` · relay: ${s.relay === true ? 'ontvangt' : s.relay === false ? 'niet bereikbaar, resultaten blijven lokaal' : s.relay === 'none' ? 'geen' : 'nog niet geprobeerd'}`;
    const l = s.last;
    $('[data-o=last]').textContent = l ? `Laatste controle: ${l.ok ? 'klopt' : 'FOUT — ' + l.reason} · ${l.records || 0} records` +
      `${l.scope === 'head' ? ' (alleen head-handtekening)' : ''}` : '';
    $('[data-o=id]').textContent = s.nodeId ? s.nodeId.slice(0, 22) + '…' : '';
  });
  target.appendChild(host);
  return host;
}

/** Start a node from data-* attributes: data-relay, data-feed, data-default="off". */
export function autoStart(ds = {}, opts = {}) {
  const node = new LightNode({
    relayUrl: ds.relay === undefined ? DEFAULT_RELAY : ds.relay || null,
    feedUrl: ds.feed || DEFAULT_FEED, defaultOn: ds.default !== 'off', ...opts,
  });
  if (ds.badge !== 'off') mountBadge(node);
  node.start();
  return node;
}

if (typeof document !== 'undefined') {
  const tag = [...document.querySelectorAll('script[type="module"][src][data-lightnode]')]
    .find(s => /lightnode\.js(?:[?#]|$)/.test(s.src));
  if (tag) {
    const go = () => { globalThis.knitwebLightNode = autoStart(tag.dataset); };
    if (document.body) go(); else addEventListener('DOMContentLoaded', go, { once: true });
  }
}
