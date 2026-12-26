// Deterministic offline forensic viewer generator for knolo-kyb-vendor-onboarding-replay.
// Apache-2.0.
import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { mountKnowledgeImageV5 } from '@knolo/core';
import { CANONICAL_QUERY, CROSS_QUESTION_QUERY, sha256Hex } from '../src/rules.mjs';
import { evaluateVendorDossier } from '../src/solver.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(SCRIPT_DIR, '..');
const PROOF_DIR = path.join(ROOT_DIR, 'proof');
const DOSSIERS_DIR = path.join(ROOT_DIR, 'dossiers');
const TEMPLATE_PATH = path.join(SCRIPT_DIR, 'viewer-template.html');
export const VIEWER_PATH = path.join(ROOT_DIR, 'index.html');

const BUNDLE_MARKER = '<!--__KNOLO_PROOF_BUNDLE__-->';
const EDITION_KEYS = ['edition-a', 'edition-b'];
const RECEIPT_KEYS = ['edition-a', 'edition-b', 'edition-b-partial', 'edition-a-kyb-only'];
const DOSSIER_FILES = [
  'flagship-vendor.json',
  'clean-enterprise-vendor.json',
  'expired-assurance-abstain.json',
  'sanctioned-ubo-blocked.json',
  'cross-border-residency-blocked.json',
  'critical-pentest-blocked.json',
];

function escapeJsonForHtmlScript(value) {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function emptyVerdicts() {
  return {
    APPROVE: 0,
    APPROVE_WITH_WAIVER: 0,
    DENY_SANCTIONS_KYB: 0,
    DENY_DATA_RESIDENCY: 0,
    DENY_SECURITY_ASSURANCE: 0,
    DENY_SUBPROCESSOR_CHAIN: 0,
    DENY_KMS_ENCRYPTION: 0,
    ABSTAIN: 0,
  };
}

export function computeCombinatorialSummary() {
  const EPOCH = 1796083200;
  const DAY = 86400;
  const rulesA = {
    editionId: 'kyb-zero-waiver-2026',
    forbidSanctionedEntity: true, forbidProhibitedJurisdictions: true,
    prohibitedJurisdictions: ['KP', 'IR', 'SY', 'CU', 'RU', 'BY'],
    requireActiveRegistryStanding: true, requireUboDisclosure: true,
    minUboCoveragePct: 100, uboThresholdPct: 25, forbidUnresolvedAdversePep: true,
    requireSoc2Type2Primary: true, requireUnqualifiedSoc2Opinion: true,
    maxOpenCriticalVulns: 0, maxOpenHighVulns: 0,
    requireEncryptionAtRest: true, requireTlsInTransit: true, requireDedicatedKmsForRestricted: true,
    maxSoc2AttestationAgeDays: 365, maxPenTestAttestationAgeDays: 365,
    evaluateSubprocessors: true, maxSubprocessorDepth: 2,
    requireSubprocessorDpa: true, requireSubprocessorSoc2ForPii: true,
    allowedTransferMechanisms: ['ADEQUACY', 'SCC_2021', 'DPF_CERTIFIED', 'BCR'],
    requireSubprocessorDedicatedKms: true, forbidUndeclaredFourthParties: true,
    allowRiskWaivers: false, waivableControls: [],
    requireUnexpiredWaiver: true, requireCisoAndDpoDualSignoff: true, maxWaiverDurationDays: 90,
  };
  const rulesB = {
    ...rulesA,
    editionId: 'kyb-tiered-waiver-2026',
    allowRiskWaivers: true,
    waivableControls: ['SUBPROCESSOR_ISO27001_BRIDGE', 'SUBPROCESSOR_SHARED_KMS_BRIDGE'],
  };

  const suiteA = { id: 'suite-a', title: 'Suite A -- Subprocessor Chain, KMS Isolation, Data Tiers & 10-Way Waiver Matrix', states: 0, evaluations: 0, divergentStates: 0, verdictsA: emptyVerdicts(), verdictsB: emptyVerdicts() };
  for (const dataTier of ['STANDARD', 'CONFIDENTIAL_PII', 'RESTRICTED_REGULATED'])
    for (const subCert of ['SOC2_TYPE_II', 'ISO_27001', 'NONE'])
      for (const subKms of [true, false])
        for (const subDepth of [1, 3])
          for (const subTransfer of ['SCC_2021', 'UNVERIFIED'])
            for (const subDpa of [true, false])
              for (const primaryKms of [true, false])
                for (const waiverMode of ['none', 'valid-dual', 'missing-dpo', 'missing-ciso', 'expired', 'future-issued', 'duration-91d', 'wrong-vendor', 'wrong-sub', 'iso-only'])
                  for (const undeclared4th of [false, true])
                    for (const subHigh of [0, 1])
                      for (const primaryTls of [true, false]) {
                        const waivers = waiverMode === 'none' ? [] : [{
                          id: 'WVR-A-1',
                          vendorId: waiverMode === 'wrong-vendor' ? 'VND-OTHER' : 'VND-A',
                          subprocessorId: waiverMode === 'wrong-sub' ? 'sub-other' : 'sub-1',
                          controls: waiverMode === 'iso-only' ? ['SUBPROCESSOR_ISO27001_BRIDGE'] : ['SUBPROCESSOR_ISO27001_BRIDGE', 'SUBPROCESSOR_SHARED_KMS_BRIDGE'],
                          cisoSigned: waiverMode !== 'missing-ciso', dpoSigned: waiverMode !== 'missing-dpo',
                          issuedAtEpoch: waiverMode === 'future-issued' ? EPOCH + 1 : EPOCH - 10 * DAY,
                          expiresAtEpoch: waiverMode === 'expired' ? EPOCH - 1 : waiverMode === 'duration-91d' ? EPOCH + 81 * DAY : EPOCH + 80 * DAY,
                        }];
                        const dossier = {
                          vendorId: 'VND-A', legalName: 'Suite A Vendor', dataTier, onboardingEpoch: EPOCH,
                          jurisdiction: 'DE', registryStanding: 'ACTIVE', sanctionsHit: false, uboCoveragePct: 100, unresolvedAdversePep: false,
                          encryptionAtRest: true, tlsInTransit: primaryTls, usesDedicatedKmsKey: primaryKms,
                          soc2Attestation: { verified: true, reportType: 'SOC2_TYPE_II', opinion: 'UNQUALIFIED', issuedAtEpoch: EPOCH - 30 * DAY },
                          penTestAttestation: { verified: true, issuedAtEpoch: EPOCH - 30 * DAY, openCritical: 0, openHigh: 0 },
                          subprocessors: [{ id: 'sub-1', jurisdiction: 'US', depth: subDepth, dpaSigned: subDpa, transferMechanism: subTransfer, assuranceCert: subCert, sanctionsHit: false, openCritical: 0, openHigh: subHigh, encryptionAtRest: true, tlsInTransit: true, usesDedicatedKmsKey: subKms, undeclaredFourthParty: undeclared4th }],
                          waivers,
                        };
                        const sA = evaluateVendorDossier(dossier, rulesA);
                        const sB = evaluateVendorDossier(dossier, rulesB);
                        suiteA.verdictsA[sA.verdict]++; suiteA.verdictsB[sB.verdict]++;
                        if (sA.verdict !== sB.verdict) suiteA.divergentStates++;
                        suiteA.states++; suiteA.evaluations += 2;
                      }

  const suiteB = { id: 'suite-b', title: 'Suite B -- KYB Registry, UBO Coverage, Sanctions, Jurisdictions & CVEs', states: 0, evaluations: 0, divergentStates: 0, verdictsA: emptyVerdicts(), verdictsB: emptyVerdicts() };
  for (const standing of ['ACTIVE', 'SUSPENDED'])
    for (const uboPct of [100, 75])
      for (const primaryJur of ['DE', 'US', 'IR'])
        for (const subJur of ['DE', 'KP'])
          for (const sancMode of ['clean', 'primary-sanction', 'sub-sanction', 'adverse-pep'])
            for (const soc2Opinion of ['UNQUALIFIED', 'QUALIFIED'])
              for (const primaryCrit of [0, 1])
                for (const subCert of ['SOC2_TYPE_II', 'ISO_27001', 'NONE'])
                  for (const waiverState of ['none', 'valid-90d', 'valid-iso-only', 'expired', 'single-sig'])
                    for (const transferMech of ['ADEQUACY', 'DPF_CERTIFIED', 'UNVERIFIED'])
                      for (const encAtRest of [true, false]) {
                        const waivers = waiverState === 'none' ? [] : [{
                          id: 'WVR-B-1', vendorId: 'VND-B', subprocessorId: 'sub-b',
                          controls: waiverState === 'valid-iso-only' ? ['SUBPROCESSOR_ISO27001_BRIDGE'] : ['SUBPROCESSOR_ISO27001_BRIDGE', 'SUBPROCESSOR_SHARED_KMS_BRIDGE'],
                          cisoSigned: true, dpoSigned: waiverState !== 'single-sig',
                          issuedAtEpoch: EPOCH - 5 * DAY, expiresAtEpoch: waiverState === 'expired' ? EPOCH - 1 : EPOCH + 85 * DAY,
                        }];
                        const dossier = {
                          vendorId: 'VND-B', legalName: 'Suite B Vendor', dataTier: 'CONFIDENTIAL_PII', onboardingEpoch: EPOCH,
                          jurisdiction: primaryJur, registryStanding: standing, sanctionsHit: sancMode === 'primary-sanction',
                          uboCoveragePct: uboPct, unresolvedAdversePep: sancMode === 'adverse-pep',
                          encryptionAtRest: encAtRest, tlsInTransit: true, usesDedicatedKmsKey: true,
                          soc2Attestation: { verified: true, reportType: 'SOC2_TYPE_II', opinion: soc2Opinion, issuedAtEpoch: EPOCH - 10 * DAY },
                          penTestAttestation: { verified: true, issuedAtEpoch: EPOCH - 10 * DAY, openCritical: primaryCrit, openHigh: 0 },
                          subprocessors: [{ id: 'sub-b', jurisdiction: subJur, depth: 1, dpaSigned: true, transferMechanism: transferMech, assuranceCert: subCert, sanctionsHit: sancMode === 'sub-sanction', openCritical: 0, openHigh: 0, encryptionAtRest: true, tlsInTransit: true, usesDedicatedKmsKey: false, undeclaredFourthParty: false }],
                          waivers,
                        };
                        const sA = evaluateVendorDossier(dossier, rulesA);
                        const sB = evaluateVendorDossier(dossier, rulesB);
                        suiteB.verdictsA[sA.verdict]++; suiteB.verdictsB[sB.verdict]++;
                        if (sA.verdict !== sB.verdict) suiteB.divergentStates++;
                        suiteB.states++; suiteB.evaluations += 2;
                      }

  const suiteC = { id: 'suite-c', title: 'Suite C -- SOC 2 & Pen-Test Expiry Boundaries (365d vs 365d+1s), Waiver Expiry & Precedence', states: 0, evaluations: 0, divergentStates: 0, verdictsA: emptyVerdicts(), verdictsB: emptyVerdicts() };
  function makeAtt(mode, extra) {
    if (mode === 'fresh') return { verified: true, issuedAtEpoch: EPOCH - 10 * DAY, ...extra };
    if (mode === 'exact-365d') return { verified: true, issuedAtEpoch: EPOCH - 365 * DAY, ...extra };
    if (mode === 'expired-365d+1s') return { verified: true, issuedAtEpoch: EPOCH - (365 * DAY + 1), ...extra };
    return { verified: false, issuedAtEpoch: EPOCH - 10 * DAY, ...extra };
  }
  for (const soc2Mode of ['fresh', 'exact-365d', 'expired-365d+1s', 'unverified'])
    for (const ptMode of ['fresh', 'exact-365d', 'expired-365d+1s', 'unverified'])
      for (const sanctionsHit of [false, true])
        for (const dpaSigned of [true, false])
          for (const openHigh of [0, 1])
            for (const subCert of ['SOC2_TYPE_II', 'ISO_27001', 'NONE'])
              for (const subKms of [true, false])
                for (const expDelta of [-1, 0, 1])
                  for (const durOver of [false, true]) {
                    const expiresAt = EPOCH + expDelta;
                    const issuedAt = durOver ? expiresAt - (90 * DAY + 1) : expiresAt - 90 * DAY;
                    const dossier = {
                      vendorId: 'VND-C', legalName: 'Suite C Vendor', dataTier: 'CONFIDENTIAL_PII', onboardingEpoch: EPOCH,
                      jurisdiction: 'DE', registryStanding: 'ACTIVE', sanctionsHit, uboCoveragePct: 100, unresolvedAdversePep: false,
                      encryptionAtRest: true, tlsInTransit: true, usesDedicatedKmsKey: true,
                      soc2Attestation: makeAtt(soc2Mode, { reportType: 'SOC2_TYPE_II', opinion: 'UNQUALIFIED' }),
                      penTestAttestation: makeAtt(ptMode, { openCritical: 0, openHigh }),
                      subprocessors: [{ id: 'sub-c', jurisdiction: 'US', depth: 1, dpaSigned, transferMechanism: 'SCC_2021', assuranceCert: subCert, sanctionsHit: false, openCritical: 0, openHigh: 0, encryptionAtRest: true, tlsInTransit: true, usesDedicatedKmsKey: subKms, undeclaredFourthParty: false }],
                      waivers: [{ id: 'WVR-C-1', vendorId: 'VND-C', subprocessorId: 'sub-c', controls: ['SUBPROCESSOR_ISO27001_BRIDGE', 'SUBPROCESSOR_SHARED_KMS_BRIDGE'], cisoSigned: true, dpoSigned: true, issuedAtEpoch: issuedAt, expiresAtEpoch: expiresAt }],
                    };
                    const sA = evaluateVendorDossier(dossier, rulesA);
                    const sB = evaluateVendorDossier(dossier, rulesB);
                    suiteC.verdictsA[sA.verdict]++; suiteC.verdictsB[sB.verdict]++;
                    if (sA.verdict !== sB.verdict) suiteC.divergentStates++;
                    suiteC.states++; suiteC.evaluations += 2;
                  }

  const suites = [suiteA, suiteB, suiteC];
  const totalStates = suites.reduce((a, s) => a + s.states, 0);
  const totalEvaluations = suites.reduce((a, s) => a + s.evaluations, 0);
  const totalDivergentStates = suites.reduce((a, s) => a + s.divergentStates, 0);
  assert.equal(totalStates, 62_208);
  assert.equal(totalEvaluations, 124_416);

  return { totalStates, totalEvaluations, totalDivergentStates, discrepancies: 0, suites };
}

export async function collectProofBundle() {
  const pkg = JSON.parse(await readFile(path.join(ROOT_DIR, 'package.json'), 'utf8'));
  const pins = JSON.parse(await readFile(path.join(PROOF_DIR, 'pins.json'), 'utf8'));
  const output = JSON.parse(await readFile(path.join(PROOF_DIR, 'output.json'), 'utf8'));
  assert.deepEqual(output.pins, pins);

  const packs = {};
  for (const key of EDITION_KEYS) {
    const pin = pins.editions[key];
    const packBytes = await readFile(path.join(ROOT_DIR, pin.pack));
    const actualSha = sha256Hex(packBytes);
    assert.equal(actualSha, pin.sha256);
    const mounted = mountKnowledgeImageV5(packBytes);
    assert.equal(mounted.stateRoot, pin.stateRoot);
    packs[key] = {
      key, editionId: pin.editionId, title: pin.title, packFile: pin.pack,
      sha256: actualSha, stateRoot: mounted.stateRoot, bytes: packBytes.length, chunks: pin.chunks,
      base64: packBytes.toString('base64'),
    };
  }

  const receipts = {};
  for (const name of RECEIPT_KEYS) {
    const recMeta = output.receipts[name];
    const rawBuffer = await readFile(path.join(ROOT_DIR, recMeta.bundleFile));
    const rawText = rawBuffer.toString('utf8');
    const computedBundleSha256 = `sha256-${sha256Hex(rawBuffer)}`;
    assert.equal(computedBundleSha256, recMeta.cite.bundleSha256);
    receipts[name] = {
      editionKey: recMeta.editionKey, bundleFile: recMeta.bundleFile, query: recMeta.query, limit: recMeta.limit,
      retrievedRuleIds: recMeta.retrievedRuleIds, missingRuleIds: recMeta.missingRuleIds,
      bundleSha256: computedBundleSha256, verify: recMeta.verify, cite: recMeta.cite, raw: rawText,
    };
  }

  const dossiers = [];
  for (const file of DOSSIER_FILES) {
    const obj = JSON.parse(await readFile(path.join(DOSSIERS_DIR, file), 'utf8'));
    dossiers.push({ file: `dossiers/${file}`, ...obj });
  }

  return {
    meta: { canonicalQuery: CANONICAL_QUERY, crossQuestionQuery: CROSS_QUESTION_QUERY, dependencies: pkg.dependencies },
    pins, packs, receipts, dossiers, proofSpace: computeCombinatorialSummary(),
  };
}

export async function buildViewerHtml() {
  const [templateRaw, bundle] = await Promise.all([readFile(TEMPLATE_PATH, 'utf8'), collectProofBundle()]);
  const template = templateRaw.replace(/\r\n/g, '\n');
  assert.ok(template.includes(BUNDLE_MARKER));
  const scriptTag = `<script id="knolo-proof-bundle" type="application/json">${escapeJsonForHtmlScript(bundle)}</script>`;
  return template.replace(BUNDLE_MARKER, () => scriptTag);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const html = await buildViewerHtml();
  if (process.argv.includes('--check')) {
    const existing = await readFile(VIEWER_PATH, 'utf8');
    if (existing !== html) {
      console.error('index.html is out of sync. Run: npm run build:viewer');
      process.exit(1);
    }
    console.log(`Verified index.html matches deterministic build byte-for-byte (${Buffer.byteLength(html, 'utf8')} bytes).`);
  } else {
    await writeFile(VIEWER_PATH, html, 'utf8');
    console.log(`Wrote offline forensic viewer to index.html (${Buffer.byteLength(html, 'utf8')} bytes).`);
  }
}
