// Scenarios of the behavior/agent proofs: scripted browser input (browser.mjs
// drive), request headers as the redeem POST would carry them and the
// behavior policy minted into the token. Shared by gen-instr-browser.mjs and
// check-go-instr.mjs; the Go side keeps its own table (instr_vectors_test.go).

const CHROME_LINUX = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";

// Header sets (Node-style lower-case names).
export const HEADER_SETS = {
  plain: { "user-agent": CHROME_LINUX },
  // high-confidence UA token (UA_TOKENS chatgpt-user)
  chatgpt: { "user-agent": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot" },
  claudeAgent: { "user-agent": `${CHROME_LINUX} Claude-Agent/1.0` },
  // medium: Claude desktop app
  claudeDesktop: { "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude/0.9.3 Chrome/130.0.6723.191 Electron/33.4.0 Safari/537.36" },
  // medium: unverified Signature-Agent claim
  signature: { "user-agent": CHROME_LINUX, "signature-agent": '"https://chatgpt.com"' },
  // low: platform header contradicts the UA
  mismatch: { "user-agent": CHROME_LINUX, "sec-ch-ua-platform": '"Windows"' },
};

// scenario: browser.mjs drive(); policy: generateChallenge opts.behavior.
export const BEHAVIOR_SCENARIOS = [
  { name: "idle-default", scenario: "idle", headers: "plain", policy: { blockAgents: "identified" } },
  { name: "idle-ag1-chatgpt", scenario: "idle", headers: "chatgpt", policy: { blockAgents: "identified" } },
  { name: "idle-ag1-claudeagent", scenario: "idle", headers: "claudeAgent", policy: { blockAgents: "identified" } },
  { name: "idle-ag0-chatgpt", scenario: "idle", headers: "chatgpt", policy: {} },
  { name: "idle-ag2-claudedesktop", scenario: "idle", headers: "claudeDesktop", policy: { blockAgents: "all" } },
  { name: "idle-ag1-claudedesktop", scenario: "idle", headers: "claudeDesktop", policy: { blockAgents: "identified" } },
  { name: "idle-ag2-signature", scenario: "idle", headers: "signature", policy: { blockAgents: "all" } },
  { name: "idle-ag1-signature", scenario: "idle", headers: "signature", policy: { blockAgents: "identified" } },
  { name: "idle-b1", scenario: "idle", headers: "plain", policy: { block: true } },
  { name: "moves-b1-ag1", scenario: "moves", headers: "plain", policy: { block: true, blockAgents: "identified" } },
  { name: "human-b1-ag1", scenario: "human", headers: "plain", policy: { block: true, blockAgents: "identified" } },
  { name: "human-b0-ag2-mismatch", scenario: "human", headers: "mismatch", policy: { blockAgents: "all" } },
  { name: "direct-b1-ag1", scenario: "direct", headers: "plain", policy: { block: true, blockAgents: "identified" } },
  { name: "direct-b0-ag2", scenario: "direct", headers: "plain", policy: { blockAgents: "all" } },
  { name: "key-b1-ag1", scenario: "key", headers: "plain", policy: { block: true, blockAgents: "identified" } },
];

// Same mapping as behaviorPolicy() with the fixed parts of this port.
export function wirePolicy(p) {
  return { b: p.block ? 1 : 0, ag: p.blockAgents === "all" ? 2 : p.blockAgents === "identified" ? 1 : 0 };
}
