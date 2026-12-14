// Registry of protocol handlers, keyed by challenge.protocol. Adding a protocol
// (e.g. stage 2 "instrumentation") = new protocol-<name>.js + one line here.
import { hashwx } from "./protocol-hashwx.js";

export const protocols = { [hashwx.name]: hashwx };
