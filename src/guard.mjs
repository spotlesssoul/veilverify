// Egress guard (Node, in-process).
//
// Purpose: after the Nym tunnel is up, this process must not be able to open
// any direct network connection except to the tunnel hosts observed during
// setup (frozen allowlist) and loopback (local UI). Everything else is
// BLOCKED before it leaves the process — this is enforcement, not detection.
//
// Honest boundary (declared in README + routing report): an in-process guard
// cannot govern child processes, native addons, worker threads with fresh
// globals, or the host OS. The application never spawns network-capable
// children on the product path; the one declared exception is the clearnet
// latency benchmark, which runs as a separate short-lived process with
// public data only (see cli.mjs `bench`) and is listed in the flow registry.
import net from 'node:net';
import tls from 'node:tls';
import http from 'node:http';
import https from 'node:https';
import dgram from 'node:dgram';
import dns from 'node:dns';
import { readFileSync } from 'node:fs';
import http2 from 'node:http2';

export class GuardBlocked extends Error {
  constructor(what, target) {
    super(`GUARD_BLOCKED ${what} -> ${target}`);
    this.name = 'GuardBlocked';
    this.code = 'GUARD_BLOCKED';
    this.what = what;
    this.target = target;
  }
}

const LOOPBACK = new Set(['127.0.0.1', '::1', 'localhost']);
const state = {
  installed: false,
  armed: false,
  allowLoopback: true,
  allowHosts: new Set(),
  observedHosts: new Set(),
  events: [],
};
const orig = {};

function cleanHost(h) {
  if (h == null) return null;
  let x = String(h).trim();
  if (!x) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(x)) { try { x = new URL(x).hostname; } catch { return '__invalid__'; } }
  if (x.startsWith('[')) { const e = x.indexOf(']'); x = e > 0 ? x.slice(1, e) : x; }
  else if ((x.match(/:/g) || []).length === 1) x = x.replace(/:\d+$/, '');
  return x.toLowerCase() || null;
}
function hostsFromObject(o) {
  if (!o || typeof o !== 'object') return [];
  if (o instanceof URL) return [cleanHost(o.hostname)];
  // Check EVERY destination field: Node dials `host` even when `hostname`
  // says localhost (confirmed bypass), so first-field-wins is unsafe.
  const out = [];
  for (const k of ['hostname', 'host', 'address', 'servername']) if (o[k] != null) out.push(cleanHost(o[k]));
  if (out.length) return out;
  if (o.path != null || o.fd != null) return ['__non_network_socket__'];
  if (o.port != null) return ['127.0.0.1'];
  return [];
}
function hostFromObject(o) { return hostsFromObject(o)[0] ?? null; }
/**
 * Normalize every Node connect/request signature to candidate host(s).
 * Handles (port, host[, opts]), (port[, opts]), (options), (path),
 * (url[, options]) — the port-first form previously read as loopback,
 * which let socket.connect(port, externalHost) bypass the guard in
 * product mode (allowLoopback). Unknown shapes yield '__unknown__'
 * so armed mode default-denies instead of guessing loopback.
 */
export function hostsOfArgs(args) {
  if (Array.isArray(args[0])) return hostsOfArgs(args[0]); // Node normalized [options, cb]
  const [a, b] = args;
  const hosts = [];
  if (typeof a === 'number') {
    if (typeof b === 'string') hosts.push(cleanHost(b));
    else if (b && typeof b === 'object') hosts.push(...hostsFromObject(b));
    else hosts.push('127.0.0.1');
  } else if (typeof a === 'string') {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(a)) hosts.push(cleanHost(a));
    else if (a.includes('/') || a.includes('\\')) hosts.push('__non_network_socket__');
    else hosts.push(cleanHost(a));
    if (b && typeof b === 'object' && !(b instanceof URL)) hosts.push(...hostsFromObject(b));
  } else if (a instanceof URL) {
    hosts.push(cleanHost(a.hostname));
    if (b && typeof b === 'object') hosts.push(...hostsFromObject(b));
  } else if (a && typeof a === 'object') {
    hosts.push(...hostsFromObject(a));
  }
  const out = hosts.filter(Boolean);
  return out.length ? out : ['__unknown__'];
}
function hostOf(target) { return hostsOfArgs([target])[0]; }
function record(kind, target, action) {
  state.events.push({ ts: new Date().toISOString(), kind, target: String(target), action });
  if (state.events.length > 5000) state.events.splice(0, 1000);
}
function isAllowed(host) {
  if (state.allowHosts.has(host)) return true;
  if (state.allowLoopback && LOOPBACK.has(host)) return true;
  return false;
}
const HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i;
export function isPlausibleHost(host) {
  return typeof host === 'string' && (HOST_RE.test(host) || net.isIP(host) !== 0);
}
// Options that can redirect a connection away from the checked hostname:
// a custom DNS lookup can resolve an allowlisted/loopback name to any IP
// (reproduced: net.connect({host:'localhost', lookup}) connected to
// 127.0.0.2 under armed guard), a custom agent/dispatcher can dial
// anywhere. Reject them when armed; product code never uses them.
function rejectRedirectOptions(kind, args) {
  if (!state.armed) return;
  const scan = (o, depth) => {
    if (!o || typeof o !== 'object' || depth > 2) return;
    for (const k of ['lookup', 'dispatcher', 'createConnection']) {
      if (typeof o[k] === 'function' || (k === 'dispatcher' && o[k])) {
        record(kind, `option:${k}`, 'BLOCKED');
        throw new GuardBlocked(kind, `custom ${k} option`);
      }
    }
    if (o.agent && typeof o.agent === 'object') scan(o.agent, depth + 1);
  };
  for (const a of args) scan(a, 0);
}
function check(kind, target) {
  const hosts = Array.isArray(target) ? target : [hostOf(target)];
  for (const host of hosts) checkHost(kind, host);
}
function checkHost(kind, host) {
  if (!state.armed) {
    if (isPlausibleHost(host)) state.observedHosts.add(host);
    record(kind, host, 'observed');
    return;
  }
  if (isAllowed(host)) { record(kind, host, 'allowed'); return; }
  record(kind, host, 'BLOCKED');
  throw new GuardBlocked(kind, host);
}


/**
 * Fetch with per-hop redirect validation (VV-08). The platform fetch
 * follows redirects internally without re-entering this wrapper, so the
 * initial-URL check alone did not explicitly validate redirect targets
 * (the socket wrapper still blocked non-allowlisted hops, but that was
 * implicit). Here redirects are followed manually: every Location is
 * checked against the same guard allowlist before the next request is
 * issued, hops are bounded, and cross-origin hops drop credential
 * headers. redirect:'manual'/'error' caller intent is preserved.
 */
const MAX_REDIRECTS = 10;
async function guardedFetch(input, init = {}) {
  rejectRedirectOptions('fetch', [init]);
  const redirectMode = init?.redirect ?? (input instanceof Request ? input.redirect : 'follow');
  let req = new Request(input, init);
  check('fetch', req.url);
  if (redirectMode !== 'follow') return orig.fetch(req, { redirect: redirectMode });
  // Replayable body bytes so 307/308 hops can resend; GET/HEAD have none.
  let body = null;
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    const buf = await req.clone().arrayBuffer().catch(() => null);
    if (buf && buf.byteLength) body = buf;
  }
  let url = req.url, method = req.method;
  let headers = new Headers(req.headers);
  for (let hop = 0; ; hop++) {
    check('fetch', url); // every hop, incl. redirect targets, before dialing
    const res = await orig.fetch(url, { method, headers, body: method === 'GET' || method === 'HEAD' ? undefined : body,
      redirect: 'manual', signal: req.signal });
    if (![301, 302, 303, 307, 308].includes(res.status)) return res;
    const loc = res.headers.get('location');
    if (!loc) return res;
    if (hop >= MAX_REDIRECTS) throw new Error(`fetch redirect limit (${MAX_REDIRECTS}) exceeded`);
    const next = new URL(loc, url);
    // Validate BEFORE following: non-allowlisted target never gets dialed.
    check('fetch.redirect', next.href);
    await res.arrayBuffer().catch(() => {}); // drain
    if (next.origin !== new URL(url).origin) {
      headers = new Headers(headers);
      headers.delete('authorization'); headers.delete('cookie'); headers.delete('host');
    }
    if (res.status === 303 || ((res.status === 301 || res.status === 302) && method === 'POST')) {
      if (method !== 'HEAD') { method = 'GET'; body = null; headers.delete('content-length'); headers.delete('content-type'); }
    }
    url = next.href;
  }
}

/** Install wrappers. Call before tunnel setup so setup hosts are observed. */
export function installGuard({ allowLoopback = true } = {}) {
  if (state.installed) return;
  state.installed = true;
  state.allowLoopback = allowLoopback;
  Object.assign(orig, {
    fetch: globalThis.fetch,
    netConnect: net.connect, netCreate: net.createConnection,
    socketConnect: net.Socket.prototype.connect,
    tlsConnect: tls.connect,
    httpRequest: http.request, httpGet: http.get,
    httpsRequest: https.request, httpsGet: https.get,
    dgramCreate: dgram.createSocket,
    dnsLookup: dns.lookup,
    dnsResolve: dns.resolve, dnsResolve4: dns.resolve4, dnsResolve6: dns.resolve6,
    dnsPromisesLookup: dns.promises?.lookup, dnsPromisesResolve: dns.promises?.resolve,
    WebSocket: globalThis.WebSocket, http2Connect: http2.connect,
  });
  globalThis.fetch = guardedFetch;
  net.connect = (...a) => { rejectRedirectOptions('net.connect', a); check('net.connect', hostsOfArgs(a)); return orig.netConnect(...a); };
  net.createConnection = (...a) => { rejectRedirectOptions('net.createConnection', a); check('net.createConnection', hostsOfArgs(a)); return orig.netCreate(...a); };
  net.Socket.prototype.connect = function (...a) { rejectRedirectOptions('net.Socket.connect', a); check('net.Socket.connect', hostsOfArgs(a)); return orig.socketConnect.apply(this, a); };
  tls.connect = (...a) => { rejectRedirectOptions('tls.connect', a); check('tls.connect', hostsOfArgs(a)); return orig.tlsConnect(...a); };
  http.request = (...a) => { rejectRedirectOptions('http.request', a); check('http.request', hostsOfArgs(a)); return orig.httpRequest(...a); };
  http.get = (...a) => { rejectRedirectOptions('http.get', a); check('http.get', hostsOfArgs(a)); return orig.httpGet(...a); };
  https.request = (...a) => { rejectRedirectOptions('https.request', a); check('https.request', hostsOfArgs(a)); return orig.httpsRequest(...a); };
  https.get = (...a) => { rejectRedirectOptions('https.get', a); check('https.get', hostsOfArgs(a)); return orig.httpsGet(...a); };
  dgram.createSocket = (...a) => {
    if (state.armed) { record('dgram.createSocket', 'udp', 'BLOCKED'); throw new GuardBlocked('dgram.createSocket', 'udp'); }
    const sock = orig.dgramCreate(...a);
    const origSend = sock.send.bind(sock);
    sock.send = (...sa) => { // pre-arm socket must not send after arm
      if (state.armed) { record('dgram.send', 'udp', 'BLOCKED'); throw new GuardBlocked('dgram.send', 'udp'); }
      return origSend(...sa);
    };
    return sock;
  };
  dns.lookup = (host, ...rest) => {
    if (state.armed && !isAllowed(host) && !net.isIP(host)) {
      record('dns.lookup', host, 'BLOCKED');
      const cb = rest[rest.length - 1];
      if (typeof cb === 'function') { process.nextTick(cb, new GuardBlocked('dns.lookup', host)); return; }
      throw new GuardBlocked('dns.lookup', host);
    }
    if (!state.armed && isPlausibleHost(host)) state.observedHosts.add(host);
    return orig.dnsLookup(host, ...rest);
  };
  const defaultDnsServers = (() => { try { const ns=process.platform==='win32'?[]:[...readFileSync('/etc/resolv.conf','utf8').matchAll(/^nameserver\s+(\S+)/gm)].map(m=>m[1]); if(ns.length) return ns; } catch {} try { return dns.getServers(); } catch { return []; } })();
  const initialCustomDns = (() => { try { const cur=dns.getServers(); return !!(cur.length && defaultDnsServers.length && JSON.stringify(cur)!==JSON.stringify(defaultDnsServers)); } catch { return false; } })();
  let globalCustomDns = initialCustomDns;
  const dnsBlocked = (host, customServers = false) => state.armed && (customServers || globalCustomDns
    || (!isAllowed(cleanHost(host) ?? '') && !net.isIP(String(host))));
  if (dns.setServers && !dns.setServers.__guarded) {
    const origSetServers = dns.setServers;
    const w = function (servers) {
      if (state.armed) { record('dns.setServers', 'dns', 'BLOCKED'); throw new GuardBlocked('dns.setServers', 'dns'); }
      const r = origSetServers.call(this, servers); globalCustomDns = JSON.stringify(servers) !== JSON.stringify(defaultDnsServers); return r;
    };
    w.__guarded = true; dns.setServers = w;
  }
  const dnsFns = ['resolve','resolve4','resolve6','resolveAny','resolveCaa','resolveCname','resolveMx','resolveNaptr','resolveNs','resolvePtr','resolveSoa','resolveSrv','resolveTxt','resolveTlsa','reverse'];
  for (const fn of dnsFns) {
    const origFn = dns[fn]; if (!origFn) continue;
    const name = 'dns.' + fn;
    dns[fn] = (host, ...rest) => {
      if (dnsBlocked(host)) {
        record(name, host, 'BLOCKED');
        const cb = rest[rest.length - 1];
        if (typeof cb === 'function') { process.nextTick(cb, new GuardBlocked(name, host)); return; }
        throw new GuardBlocked(name, host);
      }
      if (!state.armed && isPlausibleHost(host)) state.observedHosts.add(host);
      return origFn(host, ...rest);
    };
  }
  for (const [name, origFn] of []) {
    if (!origFn) continue;
    dns[name.split('.')[1]] = (host, ...rest) => {
      if (dnsBlocked(host)) {
        record(name, host, 'BLOCKED');
        const cb = rest[rest.length - 1];
        if (typeof cb === 'function') { process.nextTick(cb, new GuardBlocked(name, host)); return; }
        throw new GuardBlocked(name, host);
      }
      if (!state.armed && isPlausibleHost(host)) state.observedHosts.add(host);
      return origFn(host, ...rest);
    };
  }
  if (dns.promises && orig.dnsPromisesLookup) {
    dns.promises.lookup = async (host, ...rest) => {
      if (dnsBlocked(host)) { record('dns.promises.lookup', host, 'BLOCKED'); throw new GuardBlocked('dns.promises.lookup', host); }
      return orig.dnsPromisesLookup(host, ...rest);
    };
  }
  if (dns.promises) {
    for (const fn of dnsFns) {
      const origFn = dns.promises[fn]; if (!origFn) continue;
      dns.promises[fn] = async (host, ...rest) => {
        if (dnsBlocked(host)) { record('dns.promises.' + fn, host, 'BLOCKED'); throw new GuardBlocked('dns.promises.' + fn, host); }
        return origFn(host, ...rest);
      };
    }
  }
  for (const Cls of [dns.Resolver, dns.promises?.Resolver]) {
    if (!Cls?.prototype) continue;
    for (const fn of [...dnsFns, 'lookup']) {
      const origFn = Cls.prototype[fn]; if (!origFn || origFn.__guarded) continue;
      const wrapped = function (host, ...rest) {
        let custom = !!this.__guardCustomServers;
        try { if (!custom && this.getServers && JSON.stringify(this.getServers()) !== JSON.stringify(defaultDnsServers)) custom = true; } catch {}
        if (dnsBlocked(host, custom)) {
          record('dns.Resolver.' + fn, host, 'BLOCKED');
          const cb = rest[rest.length - 1];
          if (typeof cb === 'function') { process.nextTick(cb, new GuardBlocked('dns.Resolver.' + fn, host)); return; }
          return Promise.reject(new GuardBlocked('dns.Resolver.' + fn, host));
        }
        return origFn.call(this, host, ...rest);
      };
      wrapped.__guarded = true; Cls.prototype[fn] = wrapped;
    }
    const origSet = Cls.prototype.setServers;
    if (origSet && !origSet.__guarded) {
      const w = function (...a) { if (state.armed) { record('dns.Resolver.setServers', 'dns', 'BLOCKED'); throw new GuardBlocked('dns.Resolver.setServers', 'dns'); } const r = origSet.apply(this, a); this.__guardCustomServers = JSON.stringify(a[0]) !== JSON.stringify(defaultDnsServers); return r; };
      w.__guarded = true; Cls.prototype.setServers = w;
    }
  }
  for (const target of [dns, dns.promises]) {
    if (!target || typeof target.lookupService !== 'function' || target.lookupService.__guarded) continue;
    const origLS = target.lookupService;
    const w = function (address, port, ...rest) {
      if (state.armed) { record('dns.lookupService', String(address), 'BLOCKED'); const e = new GuardBlocked('dns.lookupService', String(address)); const cb = rest.find((a)=>typeof a==='function'); if (cb) { process.nextTick(cb, e); return; } return Promise.reject(e); }
      return origLS.call(this, address, port, ...rest);
    }; w.__guarded = true; target.lookupService = w;
  }
  for (const Cls of [dns.Resolver, dns.promises?.Resolver]) {
    const origLS = Cls?.prototype?.lookupService;
    if (!origLS || origLS.__guarded) continue;
    const w = function (address, port, ...rest) {
      if (state.armed) { record('dns.Resolver.lookupService', String(address), 'BLOCKED'); const e = new GuardBlocked('dns.Resolver.lookupService', String(address)); const cb = rest.find((a)=>typeof a==='function'); if (cb) { process.nextTick(cb, e); return; } return Promise.reject(e); }
      return origLS.call(this, address, port, ...rest);
    }; w.__guarded = true; Cls.prototype.lookupService = w;
  }
  http2.connect = (...a) => { rejectRedirectOptions('http2.connect', a); check('http2.connect', hostsOfArgs(a)); return orig.http2Connect(...a); };
  if (orig.WebSocket) {
    globalThis.WebSocket = class extends orig.WebSocket {
      constructor(url, ...rest) { check('WebSocket', url); super(url, ...rest); }
    };
  }
}

/**
 * Freeze the allowlist to hosts observed during tunnel setup, minus explicit
 * exclusions (RPC/echo hosts must never be allowlisted). After arm(), any
 * non-allowlisted egress throws GuardBlocked — including if the tunnel dies.
 * There is deliberately no disarm on the product path.
 */
export function armGuard(excludeHosts = []) {
  const exclude = new Set(excludeHosts);
  state.allowHosts = new Set([...state.observedHosts].filter((h) => isPlausibleHost(h) && !exclude.has(h) && !LOOPBACK.has(h)));
  state.armed = true;
  record('guard.arm', [...state.allowHosts].join(','), 'armed');
  return [...state.allowHosts];
}

export function guardState() {
  return {
    installed: state.installed,
    armed: state.armed,
    allowLoopback: state.allowLoopback,
    allowHosts: [...state.allowHosts],
    observedHosts: [...state.observedHosts],
    blockedCount: state.events.filter((e) => e.action === 'BLOCKED').length,
    events: state.events.slice(-200),
  };
}
export function guardEvents() { return state.events; }
