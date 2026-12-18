/* Knitweb light node — the single verification worker (module worker).
 * Runs one job at a time and reports its own elapsed time, which the page
 * charges against the duty-cycle budget. All logic lives in lightnode.js so
 * the page, this worker and the node tests share one implementation. */
import { handleJob } from './lightnode.js';

self.onmessage = async ({ data: job }) => {
  const t0 = performance.now();
  let res;
  try { res = await handleJob(job); } catch (e) { res = { error: String((e && e.message) || e) }; }
  res.id = job.id;
  res.ms = performance.now() - t0;
  self.postMessage(res, res.digests ? [res.digests.buffer] : []);
};
