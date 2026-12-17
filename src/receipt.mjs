// Receipt cross-check: a single testnet provider can fabricate a receipt
// (correct local tx hash + status 0x1 + fake block). CONFIRMED/ANCHORED
// therefore requires two distinct testnet endpoints agreeing on the
// receipt identity fields. Disagreement or second-provider unavailability
// yields UNVERIFIED, never a silent single-provider confirmation.
const eq = (a, b) => String(a ?? '').toLowerCase() === String(b ?? '').toLowerCase();
export function validateReceiptPair(a, b, expected = {}) {
  if (!a || !b) return { ok: false, reason: 'receipt missing from one provider' };
  for (const [label, r] of [['primary', a], ['cross-check', b]]) {
    if (!/^0x[0-9a-fA-F]{64}$/.test(r.transactionHash ?? '')) return { ok: false, reason: `${label} receipt hash malformed` };
    if (expected.txHash && !eq(r.transactionHash, expected.txHash)) return { ok: false, reason: `${label} receipt hash mismatch` };
    if (!['0x0', '0x1'].includes(r.status)) return { ok: false, reason: `${label} receipt status malformed` };
    if (!/^0x[0-9a-fA-F]+$/.test(r.blockNumber ?? '') || !/^0x[0-9a-fA-F]{64}$/.test(r.blockHash ?? '')) return { ok: false, reason: `${label} receipt block fields malformed` };
    if (expected.from && !eq(r.from, expected.from)) return { ok: false, reason: `${label} receipt from mismatch` };
    if (expected.to && !eq(r.to, expected.to)) return { ok: false, reason: `${label} receipt to mismatch` };
    if (expected.contractAddress && !eq(r.contractAddress, expected.contractAddress)) return { ok: false, reason: `${label} receipt contractAddress mismatch` };
  }
  for (const f of ['transactionHash', 'status', 'blockNumber', 'blockHash', 'from', 'to', 'contractAddress']) {
    if (!eq(a[f], b[f])) return { ok: false, reason: `providers disagree on receipt ${f}` };
  }
  return { ok: true, status: a.status, blockNumber: Number(BigInt(a.blockNumber)) };
}
