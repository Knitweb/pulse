// Verification time of a light-client finality proof in web/lightnode.js (#453).
//
//   python tools/light_proof_bench.py --dump DIR
//   node tools/light_proof_bench.mjs DIR/*.json
//
// Each file is {proof, trusted_set, network}. Prints the median of 50 runs after 5 warm-up runs.
import { readFileSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import * as LN from '../web/lightnode.js';

const REPEAT = 50, WARMUP = 5;
for (const file of process.argv.slice(2)) {
  const { proof, trusted_set: trustedSet, network } = JSON.parse(readFileSync(file, 'utf8'));
  const run = () => LN.verifyFinalityProof(proof, { trustedSet, network });
  const first = await run();
  if (!first.ok) throw new Error(`${file}: ${first.reason}`);
  for (let i = 0; i < WARMUP; i++) await run();
  const times = [];
  for (let i = 0; i < REPEAT; i++) {
    const t = performance.now();
    await run();
    times.push(performance.now() - t);
  }
  times.sort((a, b) => a - b);
  console.log(`${file}: n=${proof.witnesses.length} q=${proof.quorum} path=${proof.path.length} `
    + `verify ${times[REPEAT >> 1].toFixed(2)} ms`);
}
