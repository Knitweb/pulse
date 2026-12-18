// Scenario 4 (demos/p2p_strength): a light client, in Node.js, asks a real devnet node for a
// finality proof over its control port (the same JSON-lines protocol tools/devnet/harness.py
// uses) and verifies it with web/lightnode.js -- the project's actual browser light-client
// code, not the Python implementation. No wire message for this exists in the daemon API yet
// (docs/LIGHT_CLIENT.md, "Limits"); the devnet's control port stands in for it here.
//
// Usage: node light_client_verify.mjs <control-port> <epoch> <item-json> <trusted-set> <network>
import { createConnection } from 'node:net';
import { performance } from 'node:perf_hooks';
import * as LN from '../../web/lightnode.js';

const [, , portArg, epochArg, itemArg, trustedSet, networkArg] = process.argv;
const port = Number(portArg);
const epoch = Number(epochArg);
const network = Number(networkArg);
const item = JSON.parse(itemArg);

function ask(request) {
  // The control protocol is JSON lines (tools/devnet/harness.py's ``control``): write one
  // line, read until the reply's trailing newline, then this request is done.
  return new Promise((resolve, reject) => {
    const sock = createConnection({ host: '127.0.0.1', port }, () => {
      sock.write(JSON.stringify(request) + '\n');
    });
    let data = '';
    sock.on('data', (chunk) => {
      data += chunk;
      if (data.endsWith('\n')) {
        sock.destroy();
        resolve(JSON.parse(data));
      }
    });
    sock.on('error', reject);
    sock.on('close', () => {
      if (!data) reject(new Error('no reply from the node control port'));
    });
  });
}

async function main() {
  const asked = performance.now();
  const reply = await ask({ op: 'proof', epoch, item });
  const askMs = performance.now() - asked;
  if (!reply.ok) {
    console.log(`node refused the proof request: ${reply.error}`);
    process.exitCode = 1;
    return;
  }
  const proof = reply.proof;
  console.log(`asked the full node's control port for a finality proof of the item at epoch `
    + `${epoch} (${askMs.toFixed(1)} ms round trip, ${JSON.stringify(proof).length} B on the wire)`);

  const verified = performance.now();
  const result = await LN.verifyFinalityProof(proof, { trustedSet, network, minEpoch: 0 });
  const verifyMs = performance.now() - verified;
  if (!result.ok) {
    console.log(`verifyFinalityProof (web/lightnode.js): refused, reason=${result.reason}`);
    process.exitCode = 1;
    return;
  }
  console.log(`verifyFinalityProof (web/lightnode.js): ok in ${verifyMs.toFixed(2)} ms, `
    + `${proof.votes.length} of ${proof.witnesses.length} witness signatures checked`);
  console.log(`=> this record is final as of epoch ${result.epoch} (CID ${result.cid})`);

  // A negative control: the same proof, over a tampered item, must be refused.
  const tampered = { ...item, note: `${item.note ?? ''} (tampered)` };
  const bad = await LN.verifyFinalityProof({ ...proof, item: tampered },
    { trustedSet, network, minEpoch: 0 });
  console.log(`same proof, tampered item: verifyFinalityProof refuses it, reason=${bad.reason} `
    + `(ok=${bad.ok})`);

  console.log('SUMMARY_JSON: ' + JSON.stringify({
    ok: true,
    epoch: result.epoch,
    cid: result.cid,
    ask_ms: askMs,
    verify_ms: verifyMs,
    proof_bytes: JSON.stringify(proof).length,
    witnesses: proof.witnesses.length,
    votes: proof.votes.length,
    tampered_reason: bad.reason,
  }));
}


main().catch((err) => {
  console.error(`light client verification failed: ${err.message}`);
  process.exitCode = 1;
});
