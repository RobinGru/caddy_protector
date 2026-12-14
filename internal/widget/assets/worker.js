// Module worker entry for the hashwx protocol. Started with
// new Worker(url, {type: "module"}).
// In:  {module, challenge: {c, d, n}, id}
// Out: {id, progress} | {id, nonce} | {id, error}
import { solveHashwx } from "./solver.js";

self.onmessage = ({ data }) => {
  try {
    const nonce = solveHashwx(data.module, data.challenge, (hashes) =>
      self.postMessage({ id: data.id, progress: hashes }));
    self.postMessage({ id: data.id, nonce });
  } catch (err) {
    self.postMessage({ id: data.id, error: String((err && err.message) || err) });
  }
};
