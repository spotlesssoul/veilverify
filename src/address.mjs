// Wallet/token address validation for Local Console input.
// Format + EIP-55 checksum validated BEFORE any network request.
// All-lower/all-upper accepted (no checksum encoded); mixed-case must
// carry a valid checksum. Returns checksummed address or throws.
import { getAddress } from 'viem';

export function parseAddress(input, fallback, label = 'address') {
  if (input != null && typeof input !== 'string') throw new Error(`invalid ${label}: expected a string address`);
  const raw = (input == null || input.trim() === '') ? fallback : input.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(raw)) throw new Error(`invalid ${label}: expected 0x + 40 hex characters`);
  const body = raw.slice(2);
  const mixed = /[a-f]/.test(body) && /[A-F]/.test(body);
  const checksummed = getAddress(raw.toLowerCase());
  if (mixed && raw !== checksummed) throw new Error(`invalid ${label}: EIP-55 checksum mismatch`);
  return checksummed;
}
