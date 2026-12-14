// Cross-implementation vectors for internal/capcore/agents.go (header, code
// and summary part; the trace part is in gen-behavior.mjs): agentFromHeaders,
// parseSignatureAgent, agentFromCodes, summarizeAgent and the artifact table
// of the ORIGINAL capjs-core 0.1.25, plus new URL(x).host for hostOf.
//
//   node gen-agents.mjs
//
// Output (gzip): internal/capcore/testdata/agents-vectors.json.gz. Header strings are
// Latin-1 (what Node delivers); the Go test maps each rune <= 0xFF to a byte.
import { writeFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { rng } from "./instr-lib.mjs";

const require = createRequire(import.meta.url);
const coreDir = require.resolve("capjs-core").replace(/index\.js$/, "");
const agents = await import(pathToFileURL(coreDir + "agents.js").href);
const { agentFromHeaders, agentFromCodes, summarizeAgent, parseSignatureAgent, AGENT_ARTIFACTS } = agents;

const R = rng(0xa6e7);
const pick = (l) => R.pick(l);
const OUT = new URL("../../internal/capcore/testdata/agents-vectors.json.gz", import.meta.url);

// ---- artifacts / codes ----

const artifacts = Object.fromEntries(Object.entries(AGENT_ARTIFACTS).map(([k, v]) => [k, [v.agent, v.confidence]]));
const codeNames = [...Object.keys(AGENT_ARTIFACTS), "automation", "cdp_trap", "software_renderer", "__proto__", "constructor", "toString", "hasOwnProperty", "valueOf", "", "CIC_ACTIVE", "cic_active ", "x"];
const codeCases = [];
for (let i = 0; i < 300; i++) {
  const codes = Array.from({ length: R.int(0, 6) }, () => pick(codeNames));
  codeCases.push({ codes, expect: agentFromCodes(codes) });
}
for (const c of Object.keys(AGENT_ARTIFACTS)) codeCases.push({ codes: [c], expect: agentFromCodes([c]) });

// ---- headers ----

const BROWSER_UAS = [
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
  "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0",
  "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36",
  "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Mac OS X) Chrome/1",
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15",
  "curl/8.5.0",
  "",
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Claude/1.2.3 Chrome/130.0.0.0 Electron/30.0.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude/0.14.10 Chrome/136.0.0.0 Safari/537.36",
];
const TOKENS = [
  "Claude-Agent/1.0", "Claude-Agent/", "Claude-Agent/x", "claude-agent/1", "XClaude-Agent/1", "Claude-Agent1", "Google-Agent", "Google-Agent/1", "Google-Agents", "XGoogle-Agent", "google-agent",
  "Manus-User/1", "Manus-User/", "ChatGPT-User/1.0", "chatgpt-user/1.0", "ChatGPT-User/", "GrokAgent", "GrokAgent/1", "GrokAgents", "Agent-NovaAct/2", "Agent-NovaAct", "TwinAgent/1", "TwinAgent",
  "CloudflareBrowserRenderingCrawler/1.0", "CloudflareBrowserRenderingCrawler", "Claude-User", "Claude-User/1", "Claude-Users", "claude-code/1.2", "claude-code", "Claude-Code/1",
  "Perplexity-User/1.0", "MistralAI-User/1.0", "meta-externalfetcher/1.1", "Meta-ExternalFetcher/1.1", "META-EXTERNALFETCHER/", "meta-externalfetcher", "xmeta-externalfetcher/1", "meta-externalſetcher/1",
  "HarkBot/1.0", "HarkBot", "harkbot/1", ") Claude/1.2 Chrome/1", ") Claude/12.34.5.6 Chrome/9", ") Claude/1 Chrome/1", ") Claude/1.2 Chrome/", ")  Claude/1.2 Chrome/1", "Claude/1.2 Chrome/1",
  "éClaude-Agent/1", "Claude-Agent/é", "(Google-Agent)", "-Google-Agent", "Google-Agent-",
];
const SEPS = [" ", "; ", " (", ") ", "", "«"];
function randomUA() {
  const base = pick(BROWSER_UAS);
  const nTok = pick([0, 0, 1, 1, 2, 3]);
  let ua = base;
  for (let i = 0; i < nTok; i++) ua = R.chance(0.3) ? `${pick(TOKENS)}${pick(SEPS)}${ua}` : `${ua}${pick(SEPS)}${pick(TOKENS)}`;
  return ua;
}

const SA_HOSTS = [
  "chatgpt.com", "agent.bot.goog", "api.manus.im", "cursorusercontent.com", "www.browserbase.com", "www.kernel.sh", "search.bot.kernel.sh", "hark.com", "www.hyperbrowser.ai", "api.hyperbrowser.ai",
  "api.anchorbrowser.io", "web-bot-auth.cloudflare-browser-rendering-085.workers.dev", "api.agi.tech", "example.com", "EXAMPLE.org", "Chatgpt.COM", "a.b-c.d_e.example", "localhost", "my-agent.example.co.uk",
  "k1.keydirectory.signer.us-east-1.on.aws", "K1.KeyDirectory.Signer.EU-west-2.on.aws", "keydirectory.signer.us-east-1.on.aws", "x.y.keydirectory.signer.us-east-1.on.aws", "a.keydirectory.signer.us_east.on.aws",
  "1.2.3.4", "01.2.3.4", "256.1.1.1", "1.2.3", "0x7f.0.0.1", "127.1", "1.2.3.4.", "example.123", "example.0x1f", "example.0x", "a.b.", ".", "a..b", "-", "_", "a_b", "a!b", "a$b", "a'b", "a(b)", "a*b", "a+b", "a,b", "a;b", "a=b", "a~b", "a&b",
  "a b", "a<b", "a>b", "a^b", "a|b", "a[b]", "a%41", "a%zz", "a%25", "%", "xn--nxasmq6b.example", "XN--abc.example", "bücher.example", "é.example", "例.example", "Ａ.example", "a­b.example", "a b", "[::1]", "[2001:db8::1]", "[bad", "a\u0000b",
];
const SA_PORTS = ["", "", "", ":443", ":8443", ":80", ":0", ":00443", ":65535", ":65536", ":99999", ":", ":abc", ":4 4", ":-1", ":0x10", ":1e3", ":123456", ":000000000443"];
const SA_USERS = ["", "", "", "user@", "user:pw@", "a@b@", "@", ":@", "us%40er@"];
const SA_PATHS = ["", "", "/", "/.well-known/x", "?q=1", "#f", "/a/b", "\\x", "\\", "/\\"];
const SA_PRE = ["https://", "https://", "https://", "HTTPS://", "Https://", "https:///", "https:////", "https:\\\\", "https:/\\", "https:\t//", "https://\t", "https:// ", "https://\n"];

function randomUrl() {
  return `${pick(SA_PRE)}${pick(SA_USERS)}${pick(SA_HOSTS)}${pick(SA_PORTS)}${pick(SA_PATHS)}`;
}
const LABELS = ["", "", "", "sig1=", "agent=", "Sig*=", "a.b_c-d=", "1a=", "*=", "-a=", "a b=", "SIG=", "x=y=", "ké=", "K=", "agent:"];
function randomSA() {
  const n = pick([1, 1, 1, 2, 3]);
  const parts = [];
  for (let i = 0; i < n; i++) {
    const u = randomUrl();
    const q = pick(['"', '"', '"', "'", ""]);
    parts.push(`${pick(LABELS)}${q}${u}${q === "" ? "" : q}`);
  }
  let v = parts.join(pick([", ", ",", " ", ";", ""]));
  if (R.chance(0.05)) v = v.padStart(R.int(2000, 2100), " ");
  if (R.chance(0.03)) v = `${"x".repeat(R.int(1990, 2040))}${v}`;
  return v;
}

const PLATFORMS = [undefined, "", '"Windows"', '"macOS"', '"Linux"', '"Android"', '"Chrome OS"', "Windows", "Chrome OS", '"Chrome OS"', '"iOS"', '"Unknown"', 'Wind"ows', '"""', '"Mac OS X"', '"macos"', '"windows"', "Linux, Windows"];

function headerCase(ua, sa, plat) {
  const headers = {};
  if (ua !== undefined) headers["user-agent"] = ua;
  if (sa !== undefined) headers["signature-agent"] = sa;
  if (plat !== undefined) headers["sec-ch-ua-platform"] = plat;
  return { ua: ua ?? null, sa: sa ?? null, plat: plat ?? null, expect: agentFromHeaders(headers) };
}
const headerCases = [];
for (let i = 0; i < 2600; i++) {
  const ua = R.chance(0.05) ? undefined : randomUA();
  const sa = R.chance(0.55) ? undefined : randomSA();
  const plat = R.chance(0.5) ? undefined : pick(PLATFORMS);
  headerCases.push(headerCase(ua, sa, plat));
}
// Platform mismatch matrix.
for (const ua of BROWSER_UAS) for (const p of PLATFORMS) headerCases.push(headerCase(ua, undefined, p));
// Every token on its own.
for (const t of TOKENS) headerCases.push(headerCase(`Mozilla/5.0 ${t}`, undefined, undefined), headerCase(t, undefined, undefined));
// Headers object variants of the original: array values join (Go gets pre-joined text).
headerCases.push({ ua: null, sa: null, plat: null, expect: agentFromHeaders({}) });
headerCases.push({ ua: null, sa: null, plat: null, expect: agentFromHeaders(null) });

// ---- hostOf ----

function hostRef(url) {
  try {
    return new URL(url).host.toLowerCase();
  } catch {
    return null;
  }
}
// `core` cases must be inside the Go subset (plain ASCII host names, ports,
// userinfo, dotted quads): the Go test requires supported=true for them.
const CORE_HOSTS = SA_HOSTS.filter((h) => /^[A-Za-z0-9._-]+$/.test(h) && !/^xn--/i.test(h) && !/\.xn--/i.test(h) && !/(^|\.)(\d+|0x[0-9a-f]*)\.?$/i.test(h)).concat(["1.2.3.4", "255.255.255.255", "0.0.0.0", "10.0.0.1"]);
const hostCases = [];
const seenUrl = new Set();
const addHost = (url, core) => {
  if (seenUrl.has(url)) return;
  seenUrl.add(url);
  hostCases.push({ url, host: hostRef(url), core });
};
for (const h of SA_HOSTS) for (const port of SA_PORTS) addHost(`https://${h}${port}/`, false);
for (let i = 0; i < 4000; i++) addHost(randomUrl(), false);
for (let i = 0; i < 1500; i++) {
  const h = pick(CORE_HOSTS);
  addHost(`${pick(["https://", "HTTPS://", "https:///", "https:\\\\"])}${pick(SA_USERS.slice(0, 5))}${h}${pick(SA_PORTS.slice(0, 11))}${pick(SA_PATHS)}`, true);
}
// Entries flagged core must really be accepted by JS or rejected for the right reason; keep only
// those consistent with the Go subset rules (no leading-zero ports issue etc. - checked by the Go test).

// ---- parseSignatureAgent ----

const parseCases = [];
for (let i = 0; i < 600; i++) {
  const v = randomSA();
  parseCases.push({ value: v, expect: parseSignatureAgent(v) });
}
for (const v of ["", 'a="https://x"', 'A="HTTPS://X"', '="https://x"', 'a="https://"', '*="https://x"', 'a-b.c_d*="https://x/y?z", b="https://y"', '"https://x" "https://y"', 'a=https://x']) parseCases.push({ value: v, expect: parseSignatureAgent(v) });

// ---- summarizeAgent ----

const CONF = ["low", "medium", "high"];
const NAMES = [null, null, "claude-in-chrome", "browser-use", "cdp-automation", "gemini-in-chrome", "x", "signed:a.example"];
const EVID = ["artifact:cic_active", "ua:claude-agent", "signature_agent:a.example", "click:cdp_default", "typing:superhuman", "signature_agent:b.example", "input:untrusted", "web_bot_auth:old"];
const summarizeCases = [];
for (let i = 0; i < 600; i++) {
  const found = Array.from({ length: R.int(0, 6) }, () => ({ agent: pick(NAMES), confidence: pick(CONF), evidence: pick(EVID) }));
  const ver = pick([null, null, undefined, { verified: false, agent: "z", origin: "o" }, { verified: true, agent: "verified-agent", origin: "https://o.example" }]);
  const out = summarizeAgent(JSON.parse(JSON.stringify(found)), ver);
  summarizeCases.push({ found, verification: ver ?? null, expect: out });
}

const doc = { source: "capjs-core 0.1.25 agents.js", artifacts, codes: codeCases, headers: headerCases, hosts: hostCases, parse: parseCases, summarize: summarizeCases };
const nulls = hostCases.filter((h) => h.host === null).length;
console.log({ codes: codeCases.length, headers: headerCases.length, hosts: hostCases.length, hostNull: nulls, core: hostCases.filter((h) => h.core).length, parse: parseCases.length, summarize: summarizeCases.length });
const ev = {};
for (const h of headerCases) for (const e of h.expect) ev[e.evidence.split(":")[0] + ":" + (e.agent ?? "")] = (ev[e.evidence.split(":")[0] + ":" + (e.agent ?? "")] ?? 0) + 1;
console.log(Object.keys(ev).length, "distinct evidence kinds");
writeFileSync(OUT, gzipSync(JSON.stringify(doc) + "\n", { level: 9 }));
console.log("wrote", OUT.pathname);
