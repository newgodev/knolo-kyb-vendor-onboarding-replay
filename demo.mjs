// Offline dual-edition Enterprise KYB & Vendor Onboarding replay demonstration.
// Apache-2.0.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runHostGate } from './host.mjs';

const ROOT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PROOF_DIR = path.join(ROOT_DIR, 'proof');
const FLAGSHIP = path.join(ROOT_DIR, 'dossiers', 'flagship-vendor.json');
const EXPIRED = path.join(ROOT_DIR, 'dossiers', 'expired-assurance-abstain.json');

const scenarios = [
  {
    label: '1. Edition A (KYB Zero-Waiver 2026) -- Full 4/4 Rules',
    packPath: path.join(PROOF_DIR, 'edition-a.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-a.receipt.json'),
    dossierPath: FLAGSHIP,
    expectEdition: 'edition-a',
  },
  {
    label: '2. Edition B (KYB Tiered Waiver 2026) -- Same Query, Full 4/4 Rules',
    packPath: path.join(PROOF_DIR, 'edition-b.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-b.receipt.json'),
    dossierPath: FLAGSHIP,
    expectEdition: 'edition-b',
  },
  {
    label: '3. Valid-Receipt Abstention (Edition B, limit: 2 Partial Retrieval)',
    packPath: path.join(PROOF_DIR, 'edition-b.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-b-partial.receipt.json'),
    dossierPath: FLAGSHIP,
    expectEdition: 'edition-b',
  },
  {
    label: '4. Valid-Receipt Abstention (Edition B, Full 4/4 Rules + Expired SOC 2 Attestation > 365d)',
    packPath: path.join(PROOF_DIR, 'edition-b.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-b.receipt.json'),
    dossierPath: EXPIRED,
    expectEdition: 'edition-b',
  },
  {
    label: '5. Cross-Edition Pin Swap Trap (Edition A Pair vs Edition B Pin)',
    packPath: path.join(PROOF_DIR, 'edition-a.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-a.receipt.json'),
    dossierPath: FLAGSHIP,
    expectEdition: 'edition-b',
  },
  {
    label: '6. Cross-Question Replay Trap (Valid KYB-Only Receipt vs Canonical Gate)',
    packPath: path.join(PROOF_DIR, 'edition-a.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-a-kyb-only.receipt.json'),
    dossierPath: FLAGSHIP,
    expectEdition: 'edition-a',
  },
];

console.log('Knolo Enterprise KYB & Vendor Security Onboarding Replay -- Flagship Vendor: VND-2026-0418 (Helios Telemetry Cloud GmbH)');
console.log('Note: A receipt is an integrity check; it does not mean a claim is proven.\n');

for (const sc of scenarios) {
  const res = await runHostGate(sc);
  const p = res.payload;
  const summary = p.verdict === 'ABSTAIN'
    ? `ABSTAIN (${p.reason}) [exit=${res.exitCode}, receiptVerified=${p.receiptVerified}] -- ${p.detail}`
    : `${p.verdict} [exit=${res.exitCode}, edition=${p.editionId}, blocking=${p.evaluation.blockingCount}, waivers=${p.evaluation.appliedWaiverIds.join(',') || 'none'}]`;
  console.log(sc.label);
  console.log(`  -> ${summary}\n`);
}
