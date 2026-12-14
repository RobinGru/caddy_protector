// Small bounded pool of module workers. Tasks are queued; each worker runs
// one task at a time. Cancelling = terminate().

export function createPool(workerURL, size, makeWorker = (url) => new Worker(url, { type: "module" })) {
  const idle = [];
  const queue = [];
  const live = [];
  let nextId = 0;
  let closed = false;

  const dispatch = (worker, task) => {
    worker.task = task;
    worker.postMessage({ ...task.message, id: task.id });
  };
  const release = (worker) => {
    worker.task = null;
    const next = queue.shift();
    if (next) dispatch(worker, next);
    else idle.push(worker);
  };
  const fail = (worker, error) => {
    const task = worker.task;
    worker.task = null;
    if (task) task.reject(error);
  };

  for (let i = 0; i < size; i++) {
    const worker = makeWorker(workerURL);
    worker.task = null;
    worker.onmessage = ({ data }) => {
      const task = worker.task;
      if (!task || data.id !== task.id) return;
      if (data.error) { fail(worker, new Error(data.error)); release(worker); }
      else if (data.nonce !== undefined) { worker.task = null; task.resolve(data); release(worker); }
      else task.onProgress?.(data.progress);
    };
    worker.onerror = (ev) => fail(worker, new Error(ev.message || "worker error"));
    live.push(worker);
    idle.push(worker);
  }

  return {
    // Runs message on a free worker; resolves to the worker's result message.
    run(message, onProgress) {
      if (closed) return Promise.reject(new Error("pool closed"));
      return new Promise((resolve, reject) => {
        const task = { id: nextId++, message, onProgress, resolve, reject };
        const worker = idle.pop();
        if (worker) dispatch(worker, task);
        else queue.push(task);
      });
    },
    terminate() {
      closed = true;
      live.forEach((w) => w.terminate());
    },
  };
}
