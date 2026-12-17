// Parallel tunnel-start race (judge UX, 2026-12-17).
//
// Why: setupMixTunnel is once-per-process and gateway quality is a
// lottery — a single attempt measured 16-105s when it worked and
// stalled >240s on a bad gateway (operator Windows, repeated recycles).
// A judge will not wait minutes. So the supervisor races N candidate
// server processes (each draws its own gateway/IPR/identity), the
// first tunnel-ready candidate becomes the console, losers are killed.
// Privacy/fail-closed unchanged: every candidate runs cover traffic ON
// and the armed egress guard; no candidate ever falls back to clearnet;
// actions unlock only on the winner's ready tunnel.
const bounded = (v, d, lo, hi) => {
  const n = Number(v ?? d);
  return Number.isFinite(n) ? Math.min(hi, Math.max(lo, Math.round(n))) : d;
};

export function raceConfig(env = process.env) {
  return {
    candidates: bounded(env.TUNNEL_RACE_CANDIDATES, 3, 1, 5),
    // Per-candidate budget: a candidate that has not won in 75s is
    // almost certainly on a stalled gateway; kill and redraw it while
    // the others keep racing (warm retry, not a full restart).
    candidateBudgetMs: bounded(env.TUNNEL_CANDIDATE_BUDGET_MS, 75000, 30000, 300000),
    staggerMs: bounded(env.TUNNEL_RACE_STAGGER_MS, 3000, 0, 30000),
    // Phase deadline: good gateways finish registration and reach IPR
    // discovery in seconds; a candidate still pre-discovery at 40s is
    // on a stalled gateway — redraw it instead of waiting full budget.
    phaseDeadlineMs: bounded(env.TUNNEL_PHASE_DEADLINE_MS, 40000, 15000, 120000),
  };
}

/** Env for one candidate: ephemeral port, bounded setup, unique id. */
export function candidateEnv(env, index, cfg, round) {
  return {
    ...env,
    PORT: '0',
    VV_CANDIDATE: String(index),
    VV_RACE_ROUND: String(round),
    VV_RECYCLE_COUNT: String(round),
    // Candidate setup budget = race budget (unless operator pinned a
    // shorter overall timeout themselves).
    TUNNEL_SETUP_TIMEOUT_MS: String(Math.min(cfg.candidateBudgetMs,
      bounded(env.TUNNEL_SETUP_TIMEOUT_MS, cfg.candidateBudgetMs, 30000, 900000))),
    // IPR rotation must fit the candidate budget: 4 x 15s = 60s < 75s.
    ...(env.NYM_IPR_MAX_ATTEMPTS ? {} : { NYM_IPR_MAX_ATTEMPTS: '4' }),
    // Unique client id per candidate even if operator pinned a base id.
    NYM_CLIENT_ID: `${(env.NYM_CLIENT_ID ?? '').trim() || 'veilverify'}-r${round}c${index}-${Math.random().toString(36).slice(2, 8)}`,
  };
}

/** Parse one candidate stdout line into a race event (or null). */
export function parseCandidateLine(line) {
  let m = line.match(/demo UI http:\/\/127\.0\.0\.1:(\d+)/);
  if (m) return { type: 'listening', port: Number(m[1]) };
  m = line.match(/tunnel ready in (\d+)ms/);
  if (m) return { type: 'ready', setupMs: Number(m[1]) };
  m = line.match(/Websocket to "wss:\/\/([^"/]+)/);
  if (m) return { type: 'gateway', host: m[1] };
  if (/auto-discovering/.test(line)) return { type: 'ipr-discovery' };
  if (/tunnel failed:/.test(line)) return { type: 'failed' };
  return null;
}

/** A candidate is replaced when it exceeds budget without winning. */
export function shouldReplace(candidate, now, cfg) {
  if (candidate.ready) return false;
  if (now - candidate.startedAt >= cfg.candidateBudgetMs) return true;
  const preDiscovery = candidate.phase !== 'ipr-discovery';
  return preDiscovery && now - candidate.startedAt >= cfg.phaseDeadlineMs;
}

export function raceStatus(state, now = Date.now()) {
  return {
    state: state.winner ? 'ready' : 'racing',
    round: state.round,
    elapsedMs: now - state.roundStartedAt,
    candidates: state.candidates.map((c) => ({
      index: c.index, phase: c.phase, gateway: c.gateway ?? null,
      elapsedMs: now - c.startedAt, ready: Boolean(c.ready),
    })),
    // Honest ETA: typical winning setup measured 16-60s; never promise.
    eta: 'typically under 60s; a stalled gateway is redrawn at 75s',
    failClosed: true,
  };
}
