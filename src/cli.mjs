// CLI: bench | demo | report | verify-evidence
// `bench` is the ONE declared clearnet process: direct latency + direct IP,
// public data only, no wallet address. Everything else goes via mixnet.
import { writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { DATA_DIR, PROVIDERS, TESTNET_RPC, WBNB, USDT, BURN, PANCAKE_V2_ROUTER, IP_ECHO } from './config.mjs';
import { encodeFunctionData, parseAbi } from 'viem';
import { redactIp } from './report.mjs';

const cmd = process.argv[2];
mkdirSync(DATA_DIR, { recursive: true });

async function directRpc(url, method, params) {
  const t0 = Date.now();
  const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }), signal: AbortSignal.timeout(30000) });
  const j = await r.json();
  if (j.error) throw new Error(JSON.stringify(j.error));
  return { result: j.result, ms: Date.now() - t0 };
}

if (cmd === 'bench') {
  const ERC20 = parseAbi(['function balanceOf(address) view returns (uint256)']);
  const ROUTER = parseAbi(['function getAmountsOut(uint256,address[]) view returns (uint256[])']);
  const latency = { 'mainnet-read': [], 'pancakeswap-quote': [], 'testnet-read': [] };
  for (let i = 0; i < 10; i++) {
    let t = Date.now();
    await directRpc(PROVIDERS[0].url, 'eth_getBalance', [WBNB, 'latest']);
    await directRpc(PROVIDERS[0].url, 'eth_call', [{ to: USDT, data: encodeFunctionData({ abi: ERC20, functionName: 'balanceOf', args: [BURN] }) }, 'latest']);
    latency['mainnet-read'].push(Date.now() - t);
    t = Date.now();
    await directRpc(PROVIDERS[0].url, 'eth_call', [{ to: PANCAKE_V2_ROUTER, data: encodeFunctionData({ abi: ROUTER, functionName: 'getAmountsOut', args: [10n ** 18n, [WBNB, USDT]] }) }, 'latest']);
    latency['pancakeswap-quote'].push(Date.now() - t);
    t = Date.now();
    await directRpc(TESTNET_RPC, 'eth_getBalance', [BURN, 'latest']);
    latency['testnet-read'].push(Date.now() - t);
  }
  const ip = await (await fetch(IP_ECHO)).json();
  const out = { generatedAt: new Date().toISOString(), declaredClearnet: true, directIp: redactIp(ip.ip), latency }; // redacted on write (tracked file)
  writeFileSync(join(DATA_DIR, 'bench-direct.json'), JSON.stringify(out, null, 2));
  console.log('bench-direct written', JSON.stringify(out));
} else if (cmd === 'demo') {
  const { transport } = await import('./transport.mjs');
  const app = await import('./app.mjs');
  console.log('starting tunnel…');
  const s = await transport.start();
  console.log('tunnel ready', s.setupMs, 'ms coverTraffic=', s.coverTraffic);
  console.log('IPs', await app.measureIps());
  console.log('flows', JSON.stringify(await app.runFlows(), null, 2));
  console.log('latency sampling x5', JSON.stringify(await app.runLatencySampling(5)));
  console.log('integrity', JSON.stringify(await app.runIntegrity(), null, 2));
  console.log('integrity #2', JSON.stringify((await app.runIntegrity()).ms));
  console.log('integrity #3', JSON.stringify((await app.runIntegrity()).ms));
  console.log('token integrity (USDT balanceOf burn)', JSON.stringify(await app.runTokenIntegrity(), null, 2));
  console.log('attack', JSON.stringify(await app.runAttackSimulation(), null, 2));
  console.log('transfer', JSON.stringify(await app.runTransfer(), null, 2));
  console.log('anchor', JSON.stringify(await app.anchorEvidence(), null, 2));
  const report = app.currentReport({ persist: true });
  console.log('routing report written to data/routing-report.md');
  console.log(JSON.stringify(report.part4_latency, null, 2));
  await transport.shutdown();
  process.exit(0);
} else if (cmd === 'transfer-anchor') {
  const { transport } = await import('./transport.mjs');
  const app = await import('./app.mjs');
  const s = await transport.start();
  console.log('tunnel ready', s.setupMs, 'ms coverTraffic=', s.coverTraffic);
  console.log('wallet', JSON.stringify(await (await import('./flows.mjs')).testnetWalletStatus()));
  console.log('transfer', JSON.stringify(await app.runTransfer(), null, 2));
  console.log('anchor', JSON.stringify(await app.anchorEvidence(), null, 2));
  app.currentReport();
  await transport.shutdown();
  process.exit(0);
} else if (cmd === 'verify-evidence') {
  const { loadChainFile, verifyChain } = await import('./evidence.mjs');
  const file = process.argv[3] ?? join(DATA_DIR, 'evidence.jsonl');
  const records = loadChainFile(file);
  const check = verifyChain(records);
  console.log(JSON.stringify(check, null, 2));
  process.exit(check.ok ? 0 : 1);
} else if (cmd === 'report') {
  const app = await import('./app.mjs');
  console.log(JSON.stringify(app.currentReport(), null, 2));
} else {
  console.error('usage: node src/cli.mjs bench|demo|report|verify-evidence [file]');
  process.exit(2);
}
