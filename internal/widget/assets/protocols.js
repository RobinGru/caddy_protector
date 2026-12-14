// Registry of protocol handlers, keyed by challenge.protocol. Adding a protocol
// = new protocol-<name>.js + one line here.
import { hashwx } from "./protocol-hashwx.js";
import { instrumentation } from "./protocol-instrumentation.js";

export const protocols = {
  [hashwx.name]: hashwx,
  [instrumentation.name]: instrumentation,
};
