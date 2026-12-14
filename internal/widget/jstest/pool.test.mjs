import assert from "node:assert/strict";
import { test } from "node:test";
import { createPool } from "../assets/pool.js";

// Fake worker that answers on demand via reply().
const makeFake = () => {
  const workers = [];
  const factory = () => {
    const w = {
      sent: [], terminated: false,
      postMessage(m) { w.sent.push(m); },
      terminate() { w.terminated = true; },
      reply(data) { w.onmessage({ data }); },
    };
    workers.push(w);
    return w;
  };
  return { workers, factory };
};

test("queues tasks beyond pool size and reuses freed workers", async () => {
  const { workers, factory } = makeFake();
  const pool = createPool("w.js", 1, factory);
  const progress = [];
  const p1 = pool.run({ x: 1 }, (h) => progress.push(h));
  const p2 = pool.run({ x: 2 });
  assert.equal(workers[0].sent.length, 1);
  workers[0].reply({ id: workers[0].sent[0].id, progress: 10 });
  workers[0].reply({ id: workers[0].sent[0].id, nonce: "5" });
  assert.deepEqual(await p1, { id: workers[0].sent[0].id, nonce: "5" });
  assert.deepEqual(progress, [10]);
  assert.equal(workers[0].sent.length, 2);
  workers[0].reply({ id: workers[0].sent[1].id, error: "boom" });
  await assert.rejects(p2, /boom/);
  pool.terminate();
  assert.equal(workers[0].terminated, true);
  await assert.rejects(pool.run({}), /closed/);
});
