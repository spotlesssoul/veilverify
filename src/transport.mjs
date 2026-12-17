// Nym transport manager.
//
// Facts from spikes that shape this design:
// - setupMixTunnel can be called only ONCE per process. Recovery from a dead
//   tunnel is process recycle (see supervisor.mjs), not re-setup.
// - Setup takes 27–105s with large variance → explicit progress states, warm
//   tunnel started at boot, never a silent spinner.
// - After setup, requests are reliable (10/10, median ~1s) with p95 outliers.
// - Fail-closed: if the tunnel is not ready, requests throw. There is no
//   clearnet fallback anywhere in this module.
import { EventEmitter } from 'node:events';
import { installGuard, armGuard, guardState } from './guard.mjs';
import { PROVIDERS, TESTNET_RPC, IP_ECHO, COVER_TRAFFIC, RPC_TIMEOUT_MS,
  TUNNEL_SETUP_TIMEOUT_MS, NYM_IPR_ATTEMPT_TIMEOUT_MS, NYM_IPR_MAX_ATTEMPTS,
  NYM_CONNECT_TIMEOUT_MS, NYM_PREFERRED_IPR, NYM_PREFERRED_GATEWAY, NYM_CLIENT_ID, NYM_DEBUG } from './config.mjs';

/** smolmix setup options. Exported for regression tests. */
export function buildTunnelOpts(coverTraffic = COVER_TRAFFIC) {
  return {
    disableCoverTraffic: !coverTraffic,
    iprAttemptTimeoutMs: NYM_IPR_ATTEMPT_TIMEOUT_MS,
    iprMaxAttempts: NYM_IPR_MAX_ATTEMPTS,
    connectTimeoutMs: NYM_CONNECT_TIMEOUT_MS,
    clientId: NYM_CLIENT_ID,
    ...(NYM_DEBUG ? { debug: true } : {}),
    ...(NYM_PREFERRED_IPR ? { preferredIpr: NYM_PREFERRED_IPR } : {}),
    ...(NYM_PREFERRED_GATEWAY ? { preferredGateway: NYM_PREFERRED_GATEWAY } : {}),
  };
}
import { DEFAULT_POLICY, checkRpc, checkTransfer } from './policy.mjs';
import { parseTransaction } from 'viem';


async function readCapped(res, cap=2_000_000) {
  if (!res.body?.getReader) { const t=await res.text(); if(t.length>cap) throw new Error('RPC response too large'); return t; }
  const reader=res.body.getReader(); const chunks=[]; let total=0;
  for(;;){ const {done,value}=await reader.read(); if(done)break; total+=value.length; if(total>cap){ try{await reader.cancel()}catch{} throw new Error('RPC response too large'); } chunks.push(value); }
  return Buffer.concat(chunks).toString('utf8');
}

export class TransportNotReady extends Error {
  constructor(state) { super(`TRANSPORT_NOT_READY state=${state}`); this.code = 'TRANSPORT_NOT_READY'; }
}

class Transport extends EventEmitter {
  constructor() {
    super();
    this.state = 'idle'; // idle | starting | ready | dead
    this.startedAt = null;
    this.readyAt = null;
    this.setupMs = null;
    this.coverTraffic = COVER_TRAFFIC;
    this.error = null;
    this.requestStats = { ok: 0, failed: 0, samplesMs: [] };
    this._mixFetch = null;
    this._disconnect = null;
  }

  status() {
    return {
      state: this.state,
      coverTraffic: this.coverTraffic,
      setupMs: this.setupMs,
      elapsedMs: this.state === 'starting' ? Date.now() - this.startedAt : null,
      setup: {
        overallTimeoutMs: TUNNEL_SETUP_TIMEOUT_MS,
        iprAttemptTimeoutMs: NYM_IPR_ATTEMPT_TIMEOUT_MS,
        iprMaxAttempts: NYM_IPR_MAX_ATTEMPTS,
        connectTimeoutMs: NYM_CONNECT_TIMEOUT_MS,
    clientId: NYM_CLIENT_ID,
    ...(NYM_DEBUG ? { debug: true } : {}),
        preferredIprConfigured: Boolean(NYM_PREFERRED_IPR),
        preferredGatewayConfigured: Boolean(NYM_PREFERRED_GATEWAY),
        recycleCount: Number(process.env.VV_RECYCLE_COUNT ?? 0) || 0,
        raceCandidate: process.env.VV_CANDIDATE ?? null,
        raceRound: Number(process.env.VV_RACE_ROUND ?? 0) || 0,
        clientId: NYM_CLIENT_ID,
        phase: this.phase ?? null,
      },
      error: this.error,
      requests: { ok: this.requestStats.ok, failed: this.requestStats.failed },
      guard: { armed: guardState().armed, allowHosts: guardState().allowHosts, blockedCount: guardState().blockedCount },
    };
  }

  _setState(state, extra = {}) {
    this.state = state;
    this.emit('state', this.status());
    return extra;
  }

  /**
   * Install guard monitor, set up tunnel (hosts observed), then freeze the
   * guard allowlist excluding every RPC/echo host. After this resolves, the
   * only way out of the process is the mixnet (plus loopback UI).
   */
  async start() {
    if (this.state === 'starting' || this.state === 'ready') return this.status();
    installGuard({ allowLoopback: true });
    this.startedAt = Date.now();
    this._setState('starting');
    try {
      const { setupMixTunnel, mixFetch, disconnectMixTunnel, getTunnelState } = await import('@nymproject/mix-fetch');
      const setupTimeoutMs = TUNNEL_SETUP_TIMEOUT_MS;
      console.log(`[tunnel] setup: cover=${this.coverTraffic ? 'on' : 'off'} iprAttemptTimeout=${NYM_IPR_ATTEMPT_TIMEOUT_MS}ms iprMaxAttempts=${NYM_IPR_MAX_ATTEMPTS} connectTimeout=${NYM_CONNECT_TIMEOUT_MS}ms overall=${setupTimeoutMs}ms preferredIpr=${NYM_PREFERRED_IPR ? 'pinned' : 'auto'} preferredGateway=${NYM_PREFERRED_GATEWAY ? 'pinned' : 'auto'} recycle=${process.env.VV_RECYCLE_COUNT ?? 0}`);
      this.phase = 'connecting';
      const phasePoll = setInterval(async () => {
        try { this.phase = (await getTunnelState())?.state ?? this.phase; } catch { /* diagnostics only */ }
        console.log(`[tunnel] setup phase=${this.phase} elapsed=${Math.round((Date.now() - this.startedAt) / 1000)}s budget=${Math.round(setupTimeoutMs / 1000)}s (bad gateway stalls silently; recycle draws a fresh one)`);
      }, 30000);
      phasePoll.unref?.();
      try {
      await Promise.race([
        setupMixTunnel(buildTunnelOpts(this.coverTraffic)),
        new Promise((_, reject) => setTimeout(() => reject(new Error(
          `tunnel setup timeout after ${setupTimeoutMs}ms (IPR/gateway handshake did not complete; supervisor will recycle with a fresh gateway/IPR selection)`)), setupTimeoutMs).unref?.()),
      ]);
      } finally { clearInterval(phasePoll); }
      this.phase = 'ready';
      this._mixFetch = mixFetch;
      this._disconnect = disconnectMixTunnel;
      const exclude = [...PROVIDERS.map((p) => new URL(p.url).hostname),
        new URL(TESTNET_RPC).hostname, new URL(IP_ECHO).hostname];
      armGuard(exclude);
      this.readyAt = Date.now();
      this.setupMs = this.readyAt - this.startedAt;
      this._setState('ready');
    } catch (e) {
      this.error = String(e?.message ?? e).slice(0, 300);
      this._setState('dead');
      throw e;
    }
    return this.status();
  }

  /** Fetch through the mixnet. Throws if tunnel not ready — never falls back. */
  async fetch(url, init = {}) {
    if (this.state !== 'ready' || !this._mixFetch) throw new TransportNotReady(this.state);
    const t0 = Date.now();
    try {
      const res = await this._mixFetch(url, { ...init, signal: init.signal ?? AbortSignal.timeout(RPC_TIMEOUT_MS) });
      const ms = Date.now() - t0;
      this.requestStats.ok++;
      this.requestStats.samplesMs.push(ms); if (this.requestStats.samplesMs.length>1000) this.requestStats.samplesMs.splice(0,500);
      return { res, ms };
    } catch (e) {
      this.requestStats.failed++;
      // A shutdown error means the tunnel is gone; only process recycle recovers.
      if (/shutdown|not ready|disconnected/i.test(String(e?.message ?? e))) this._setState('dead');
      throw e;
    }
  }

  /** JSON-RPC call through the mixnet. Returns {result, ms, bytes}. */
  async rpc(url, method, params = [], { timeoutMs = RPC_TIMEOUT_MS } = {}) {
    const pol = checkRpc(DEFAULT_POLICY, { method, host: new URL(url).hostname });
    if (!pol.allow) throw new Error(`POLICY_REJECTED ${pol.reason}`);
    const { res, ms } = await this.fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await readCapped(res);
    let json;
    try { json = JSON.parse(text); } catch { throw new Error(`non-JSON RPC response from ${new URL(url).hostname}: ${text.slice(0, 120)}`); }
    if (json.error) throw new Error(`RPC ${method} @${new URL(url).hostname}: ${JSON.stringify(json.error).slice(0, 200)}`);
    if (json.id !== 1 || !('result' in json)) throw new Error(`malformed RPC response from ${new URL(url).hostname} (id/result)`);
    return { result: json.result, ms, bytes: text.length };
  }


  /**
   * The ONLY raw-transaction egress (VV-14). Generic rpc()/rpcBatch()
   * reject eth_sendRawTransaction. Here the signed transaction is
   * DECODED and must match the exact transaction the signing boundary
   * intended ({chainId, to, valueWei, data}) and pass checkTransfer
   * policy (chain/value/destination/calldata) before broadcast.
   * Contract creation (anchor deploy) requires explicit
   * expected.contractCreation with value 0 on an allowed chain.
   */
  async sendSignedTransaction(url, signed, { expected, timeoutMs = RPC_TIMEOUT_MS } = {}) {
    const host = new URL(url).hostname;
    if (!DEFAULT_POLICY.allowedHosts.includes(host)) throw new Error(`POLICY_REJECTED host ${host} not in allowlist`);
    if (!expected) throw new Error('POLICY_REJECTED sendSignedTransaction requires expected tx context');
    let tx;
    try { tx = parseTransaction(signed); } catch { throw new Error('POLICY_REJECTED signed transaction does not decode'); }
    if (tx.authorizationList?.length || tx.accessList?.length || tx.maxFeePerBlobGas != null) throw new Error('POLICY_REJECTED authorization/access/blob fields not allowed');
    const gasCap = 700000n, feeCapWei = 2000000000000000n; // 0.002 BNB max fee
    const gasPrice = tx.gasPrice ?? tx.maxFeePerGas ?? 0n;
    if ((tx.gas ?? 0n) > gasCap || (tx.gas ?? 0n) * gasPrice > feeCapWei) throw new Error('POLICY_REJECTED gas/fee cap exceeded');
    const valueWei = (tx.value ?? 0n).toString();
    const data = tx.data ?? '0x';
    if (Number(tx.chainId) !== Number(expected.chainId)) throw new Error('POLICY_REJECTED decoded chainId != expected');
    if (valueWei !== BigInt(expected.valueWei ?? 0).toString()) throw new Error('POLICY_REJECTED decoded value != expected');
    if ((data || '0x').toLowerCase() !== (expected.data ?? '0x').toLowerCase()) throw new Error('POLICY_REJECTED decoded calldata != expected');
    if (expected.contractCreation) {
      if (tx.to != null) throw new Error('POLICY_REJECTED expected contract creation but tx has destination');
      if (!DEFAULT_POLICY.allowedChainIds.includes(Number(tx.chainId)) || valueWei !== '0') {
        throw new Error('POLICY_REJECTED contract creation outside policy (chain/value)');
      }
    } else {
      if (!tx.to || tx.to.toLowerCase() !== String(expected.to).toLowerCase()) {
        throw new Error('POLICY_REJECTED decoded destination != expected');
      }
      const pol = checkTransfer(DEFAULT_POLICY, { chainId: Number(tx.chainId), valueWei, to: tx.to, data });
      // Anchor calls carry calldata to our own deployed contract; the
      // signing boundary names it explicitly in expected.allowedContract.
      const anchorOk = expected.allowedContract && tx.to.toLowerCase() === expected.allowedContract.toLowerCase() && (data.startsWith('0xdb2c4aca') || data === '0x')
        && DEFAULT_POLICY.allowedChainIds.includes(Number(tx.chainId))
        && BigInt(valueWei) <= BigInt(DEFAULT_POLICY.maxTransferWei);
      if (!pol.allow && !anchorOk) throw new Error(`POLICY_REJECTED ${pol.reason}`);
    }
    const { res, ms } = await this.fetch(url, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_sendRawTransaction', params: [signed] }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await readCapped(res);
    let json;
    try { json = JSON.parse(text); } catch { throw new Error('non-JSON RPC response (sendSignedTransaction)'); }
    if (json.error) throw new Error(`RPC eth_sendRawTransaction @${host}: ${JSON.stringify(json.error).slice(0, 200)}`);
    if (json.id !== 1 || !('result' in json)) throw new Error('malformed RPC response (sendSignedTransaction)');
    return { result: json.result, ms, bytes: text.length };
  }

  /** JSON-RPC batch through the mixnet. Returns {results:[{result}|{error}], ms, bytes}. */
  async rpcBatch(url, calls, { timeoutMs = RPC_TIMEOUT_MS } = {}) {
    for (const c of calls) {
      const pol = checkRpc(DEFAULT_POLICY, { method: c.method, host: new URL(url).hostname });
      if (!pol.allow) throw new Error(`POLICY_REJECTED ${pol.reason}`);
    }
    const { res, ms } = await this.fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(calls.map((c, i) => ({ jsonrpc: '2.0', id: i + 1, method: c.method, params: c.params }))),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await readCapped(res);
    let json;
    try { json = JSON.parse(text); } catch { throw new Error(`non-JSON RPC batch response from ${new URL(url).hostname}: ${text.slice(0, 120)}`); }
    if (!Array.isArray(json)) throw new Error(`RPC batch @${new URL(url).hostname}: expected array, got ${text.slice(0, 160)}`);
    const byId = new Map(json.map((j) => [j.id, j]));
    const results = calls.map((c, i) => {
      const j = byId.get(i + 1);
      if (!j) return { error: `missing batch response id ${i + 1}` };
      return j.error ? { error: JSON.stringify(j.error).slice(0, 200) } : { result: j.result };
    });
    return { results, ms, bytes: text.length };
  }

  /**
   * Drill only: simulate tunnel death (disconnect + state=dead) so the
   * recovery drill can prove fail-closed behavior and supervisor recycle.
   * After this, fetch() throws TRANSPORT_NOT_READY — no clearnet fallback.
   */
  async simulateDeath() {
    try { await this._disconnect?.(); } catch { /* already down */ }
    this._mixFetch = null;
    this.error = 'SIMULATED_TUNNEL_DEATH (recovery drill)';
    this._setState('dead');
    return this.status();
  }

  async shutdown() {
    try { await this._disconnect?.(); } catch { /* already down */ }
    this._setState('dead');
  }
}

export const transport = new Transport();
