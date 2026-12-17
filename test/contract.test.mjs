// EvidenceAnchor contract tests on a local EVM (@ethereumjs/vm).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createVM } from '@ethereumjs/vm';
import { createBlock } from '@ethereumjs/block';
import { createCustomCommon, Mainnet } from '@ethereumjs/common';
import { createAddressFromString, hexToBytes, bytesToHex, createAccount } from '@ethereumjs/util';
import { encodeFunctionData, decodeFunctionResult } from 'viem';

const artifact = JSON.parse(readFileSync(new URL('../contracts/EvidenceAnchor.json', import.meta.url), 'utf8'));
const DEPLOYER = createAddressFromString('0x1111111111111111111111111111111111111111');

async function setup() {
  const common = createCustomCommon({ chainId: 97 }, Mainnet);
  const vm = await createVM({ common });
  await vm.stateManager.putAccount(DEPLOYER, createAccount({ balance: 10n ** 19n, nonce: 0n }));
  const deploy = await vm.evm.runCall({ caller: DEPLOYER, data: hexToBytes(artifact.bytecode), gasLimit: 2_000_000n });
  assert.equal(deploy.execResult.exceptionError, undefined);
  return { vm, contract: deploy.createdAddress };
}
async function call(vm, contract, fn, args) {
  const data = encodeFunctionData({ abi: artifact.abi, functionName: fn, args });
  const block = createBlock({ header: { number: 1n, timestamp: 1765936800n, gasLimit: 30_000_000n } }, { common: vm.common });
  const r = await vm.evm.runCall({ caller: DEPLOYER, to: contract, data: hexToBytes(data), gasLimit: 500_000n, block });
  return r;
}

test('anchor stores root+count, isAnchored flips, duplicate rejected', async () => {
  const { vm, contract } = await setup();
  const root = '0x' + 'ab'.repeat(32);
  let r = await call(vm, contract, 'isAnchored', [root]);
  assert.equal(decodeFunctionResult({ abi: artifact.abi, functionName: 'isAnchored', data: bytesToHex(r.execResult.returnValue) }), false);
  r = await call(vm, contract, 'anchor', [root, 7n]);
  assert.equal(r.execResult.exceptionError, undefined);
  r = await call(vm, contract, 'isAnchored', [root]);
  assert.equal(decodeFunctionResult({ abi: artifact.abi, functionName: 'isAnchored', data: bytesToHex(r.execResult.returnValue) }), true);
  r = await call(vm, contract, 'getAnchor', [root]);
  const [anchorer, count] = decodeFunctionResult({ abi: artifact.abi, functionName: 'getAnchor', data: bytesToHex(r.execResult.returnValue) });
  assert.equal(anchorer.toLowerCase(), DEPLOYER.toString().toLowerCase());
  assert.equal(count, 7n);
  r = await call(vm, contract, 'anchor', [root, 7n]);
  assert.ok(r.execResult.exceptionError, 'duplicate anchor must revert');
  r = await call(vm, contract, 'anchor', ['0x' + '00'.repeat(32), 1n]);
  assert.ok(r.execResult.exceptionError, 'zero root must revert');
});
