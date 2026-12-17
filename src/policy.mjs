// Agent policy enforcement point (P2, minimal but real).
// Policy is checked where the action is taken (before signing / before RPC
// dispatch), not in the UI. Every decision is returned for evidence logging.
// An agent that bypasses this module bypasses the product boundary — the
// guard + signing boundary are the enforcement points, declared honestly.
export const DEFAULT_POLICY = {
  // Generic RPC is READ-ONLY (VV-14): eth_sendRawTransaction is NOT here.
  // Raw transactions may only leave through transport.sendSignedTransaction,
  // which decodes the signed tx and checks it against policy + the exact
  // transaction the signing boundary intended to send.
  allowedMethods: ['eth_getBalance', 'eth_call', 'eth_getBlockByNumber', 'eth_getProof',
    'eth_blockNumber', 'eth_getTransactionCount', 'eth_gasPrice',
    'eth_getTransactionReceipt'],
  allowedHosts: ['bsc-dataseed.bnbchain.org', 'bsc-rpc.publicnode.com',
    'bsc-mainnet.public.blastapi.io', 'rpc-bsc.48.club', 'bsc-testnet-rpc.publicnode.com', 'bsc-testnet-dataseed.bnbchain.org'],
  allowedChainIds: [56, 97],
  maxTransferWei: (10n ** 16n).toString(), // 0.01 BNB/tBNB per transfer
  allowedContracts: null, // null = any read; writes checked by value+chain
};

export function checkRpc(policy, { method, host }) {
  if (method === 'eth_sendRawTransaction') {
    return { allow: false, reason: 'eth_sendRawTransaction is not a generic RPC method; use the policy-checked signing boundary (sendSignedTransaction)' };
  }
  if (!policy.allowedMethods.includes(method)) return { allow: false, reason: `method ${method} not in allowlist` };
  if (!policy.allowedHosts.includes(host)) return { allow: false, reason: `host ${host} not in allowlist` };
  return { allow: true, reason: 'method+host allowlisted' };
}
export function checkTransfer(policy, { chainId, valueWei, to, data = null }) {
  if (!policy.allowedChainIds.includes(chainId)) return { allow: false, reason: `chainId ${chainId} not allowed` };
  let value;
  try { value = BigInt(valueWei); } catch { return { allow: false, reason: 'valueWei not an integer' }; }
  if (value < 0n) return { allow: false, reason: 'negative value' };
  if (value > BigInt(policy.maxTransferWei)) return { allow: false, reason: `value ${valueWei} exceeds limit ${policy.maxTransferWei}` };
  if (!/^0x[0-9a-fA-F]{40}$/.test(to ?? '')) return { allow: false, reason: 'invalid destination address' };
  if (/^0x0{40}$/i.test(to)) return { allow: false, reason: 'zero-address destination' };
  const hasCalldata = data != null && data !== '0x' && data !== '';
  if (hasCalldata && !(policy.allowedContracts ?? []).map((a) => a.toLowerCase()).includes(to.toLowerCase())) {
    return { allow: false, reason: 'calldata to non-allowlisted contract' };
  }
  return { allow: true, reason: 'chain+value+destination within policy' };
}
