import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseAddress } from '../src/address.mjs';
import { WBNB, USDT } from '../src/config.mjs';

const CHOSEN = '0x52908400098527886E0F7030069857D2E4169EE7'; // checksummed example

test('address input: valid checksummed/lowercase accepted, empty uses fallback', () => {
  assert.equal(parseAddress(CHOSEN, WBNB), CHOSEN);
  assert.equal(parseAddress(CHOSEN.toLowerCase(), WBNB), CHOSEN);
  assert.equal(parseAddress('', WBNB), WBNB);
  assert.equal(parseAddress(undefined, USDT, 'token contract address'), USDT);
});

test('address input: bad format and bad checksum rejected pre-network', () => {
  assert.throws(() => parseAddress('0x1234', WBNB, 'wallet address'), /invalid wallet address/);
  assert.throws(() => parseAddress('not-an-address', WBNB), /invalid/);
  const badChecksum = '0x52908400098527886e0F7030069857D2E4169EE7';
  assert.throws(() => parseAddress(badChecksum, WBNB), /checksum mismatch/);
});

test('address input: chosen address is what verifier queries (mock rpc capture)', async () => {
  const { verifyBalanceLive } = await import('../src/verifier.mjs');
  const seen = [];
  const header = { number: '0x1', hash: '0x' + 'ab'.repeat(32), stateRoot: '0x' + 'cd'.repeat(32) };
  const rpcFn = async (url, method, params) => {
    seen.push([method, params]);
    if (method === 'eth_getBlockByNumber') return { result: header, ms: 1 };
    if (method === 'eth_getBalance') return { result: '0x0', ms: 1 };
    if (method === 'eth_getProof') return { result: { address: params[0], accountProof: [], balance: '0x0', codeHash: '0x' + '00'.repeat(32), nonce: '0x0', storageHash: '0x' + '00'.repeat(32), storageProof: [] }, ms: 1 };
    throw new Error('unexpected ' + method);
  };
  const providers = [{ name: 'a', url: 'https://a.example' }, { name: 'b', url: 'https://b.example' }];
  const address = parseAddress(CHOSEN.toLowerCase(), WBNB);
  await verifyBalanceLive({ rpcFn, providers, proofProvider: providers[0], address, proofRetries: 0 });
  const balanceParams = seen.filter(([m]) => m === 'eth_getBalance').map(([, p]) => p[0]);
  const proofParams = seen.filter(([m]) => m === 'eth_getProof').map(([, p]) => p[0]);
  assert.ok(balanceParams.length >= 2 && balanceParams.every((a) => a === CHOSEN), `claims queried ${balanceParams}`);
  assert.ok(proofParams.length >= 1 && proofParams.every((a) => a === CHOSEN), `proof queried ${proofParams}`);
});
