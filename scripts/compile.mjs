// Compile EvidenceAnchor.sol with solc-js. Output: contracts/EvidenceAnchor.json
import solc from 'solc';
import { readFileSync, writeFileSync } from 'node:fs';

const source = readFileSync(new URL('../contracts/EvidenceAnchor.sol', import.meta.url), 'utf8');
const input = {
  language: 'Solidity',
  sources: { 'EvidenceAnchor.sol': { content: source } },
  settings: { optimizer: { enabled: true, runs: 200 },
    outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } } },
};
const out = JSON.parse(solc.compile(JSON.stringify(input)));
const errors = (out.errors ?? []).filter((e) => e.severity === 'error');
if (errors.length) { console.error(errors.map((e) => e.formattedMessage).join('\n')); process.exit(1); }
const c = out.contracts['EvidenceAnchor.sol'].EvidenceAnchor;
const artifact = { abi: c.abi, bytecode: '0x' + c.evm.bytecode.object, solcVersion: solc.version() };
writeFileSync(new URL('../contracts/EvidenceAnchor.json', import.meta.url), JSON.stringify(artifact, null, 2));
console.log('compiled EvidenceAnchor, bytecode bytes:', (artifact.bytecode.length - 2) / 2, 'solc', artifact.solcVersion);
