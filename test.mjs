// Exhaustive 62,208-state formal oracle verification (124,416 dual-edition checks),
// canonical KYB vendor dossier tests, dual-signed waiver scope & duration proofs,
// expired SOC2/pen-test attestation abstention, and adversarial receipt-guard tests.
// Apache-2.0.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { oracleEvaluateVendorDossier } from './src/oracle.mjs';
import {
  CANONICAL_QUERY,
  CROSS_QUESTION_QUERY,
  extractRulesFromReceipt,
  parseRuleChunk,
} from './src/rules.mjs';
import { evaluateVendorDossier } from './src/solver.mjs';

const ROOT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PROOF_DIR = path.join(ROOT_DIR, 'proof');
const DOSSIERS_DIR = path.join(ROOT_DIR, 'dossiers');
const EPOCH = 1796083200;
const DAY = 86400;

export const RULES_EDITION_A = Object.freeze({
  editionId: 'kyb-zero-waiver-2026',
  forbidSanctionedEntity: true,
  forbidProhibitedJurisdictions: true,
  prohibitedJurisdictions: ['KP', 'IR', 'SY', 'CU', 'RU', 'BY'],
  requireActiveRegistryStanding: true,
  requireUboDisclosure: true,
  minUboCoveragePct: 100,
  uboThresholdPct: 25,
  forbidUnresolvedAdversePep: true,
  requireSoc2Type2Primary: true,
  requireUnqualifiedSoc2Opinion: true,
  maxOpenCriticalVulns: 0,
  maxOpenHighVulns: 0,
  requireEncryptionAtRest: true,
  requireTlsInTransit: true,
  requireDedicatedKmsForRestricted: true,
  maxSoc2AttestationAgeDays: 365,
  maxPenTestAttestationAgeDays: 365,
  evaluateSubprocessors: true,
  maxSubprocessorDepth: 2,
  requireSubprocessorDpa: true,
  requireSubprocessorSoc2ForPii: true,
  allowedTransferMechanisms: ['ADEQUACY', 'SCC_2021', 'DPF_CERTIFIED', 'BCR'],
  requireSubprocessorDedicatedKms: true,
  forbidUndeclaredFourthParties: true,
  allowRiskWaivers: false,
  waivableControls: [],
  requireUnexpiredWaiver: true,
  requireCisoAndDpoDualSignoff: true,
  maxWaiverDurationDays: 90,
});

export const RULES_EDITION_B = Object.freeze({
  ...RULES_EDITION_A,
  editionId: 'kyb-tiered-waiver-2026',
  allowRiskWaivers: true,
  waivableControls: ['SUBPROCESSOR_ISO27001_BRIDGE', 'SUBPROCESSOR_SHARED_KMS_BRIDGE'],
});

function assertSolverMatchesOracle(dossier, rules, label) {
  const sol = evaluateVendorDossier(dossier, rules);
  const ora = oracleEvaluateVendorDossier(dossier, rules);
  assert.equal(sol.verdict, ora.verdict, `${label}: verdict mismatch (${sol.verdict} vs ${ora.verdict})`);
  assert.equal(sol.reason, ora.reason, `${label}: reason mismatch`);
  assert.equal(sol.approved, ora.approved, `${label}: approved mismatch`);
  assert.equal(sol.blockingCount, ora.blockingCount, `${label}: blockingCount mismatch`);
  assert.deepEqual(sol.counts, ora.counts, `${label}: counts mismatch`);
  assert.deepEqual(sol.appliedWaiverIds, ora.appliedWaiverIds, `${label}: appliedWaiverIds mismatch`);
  return sol;
}

test('All 6 canonical KYB vendor dossiers match expected Edition A/B verdicts and agree 100% with independent oracle', async () => {
  const cases = [
    { file: 'flagship-vendor.json', a: 'DENY_SUBPROCESSOR_CHAIN', b: 'APPROVE_WITH_WAIVER' },
    { file: 'clean-enterprise-vendor.json', a: 'APPROVE', b: 'APPROVE' },
    { file: 'expired-assurance-abstain.json', a: 'ABSTAIN', b: 'ABSTAIN' },
    { file: 'sanctioned-ubo-blocked.json', a: 'DENY_SANCTIONS_KYB', b: 'DENY_SANCTIONS_KYB' },
    { file: 'cross-border-residency-blocked.json', a: 'DENY_DATA_RESIDENCY', b: 'DENY_DATA_RESIDENCY' },
    { file: 'critical-pentest-blocked.json', a: 'DENY_SECURITY_ASSURANCE', b: 'DENY_SECURITY_ASSURANCE' },
  ];
  for (const tc of cases) {
    const dossier = JSON.parse(await readFile(path.join(DOSSIERS_DIR, tc.file), 'utf8'));
    const solA = assertSolverMatchesOracle(dossier, RULES_EDITION_A, `${tc.file}[A]`);
    const solB = assertSolverMatchesOracle(dossier, RULES_EDITION_B, `${tc.file}[B]`);
    assert.equal(solA.verdict, tc.a, `${tc.file}: Edition A verdict mismatch`);
    assert.equal(solB.verdict, tc.b, `${tc.file}: Edition B verdict mismatch`);
  }
});

test('Exhaustive Suite A (23,040 states / 46,080 dual-edition checks): Subprocessor chain, KMS isolation, data-tier ceilings & 10-way dual-signed waiver scope matrix match oracle with 0 mismatches', () => {
  let states = 0;
  let divergent = 0;

  for (const dataTier of ['STANDARD', 'CONFIDENTIAL_PII', 'RESTRICTED_REGULATED']) {
    for (const subCert of ['SOC2_TYPE_II', 'ISO_27001', 'NONE']) {
      for (const subKms of [true, false]) {
        for (const subDepth of [1, 3]) {
          for (const subTransfer of ['SCC_2021', 'UNVERIFIED']) {
            for (const subDpa of [true, false]) {
              for (const primaryKms of [true, false]) {
                for (const waiverMode of [
                  'none', 'valid-dual', 'missing-dpo', 'missing-ciso', 'expired',
                  'future-issued', 'duration-91d', 'wrong-vendor', 'wrong-sub', 'iso-only',
                ]) {
                  for (const undeclared4th of [false, true]) {
                    for (const subHigh of [0, 1]) {
                      for (const primaryTls of [true, false]) {
                        const waivers = [];
                        if (waiverMode !== 'none') {
                          waivers.push({
                            id: 'WVR-A-1',
                            vendorId: waiverMode === 'wrong-vendor' ? 'VND-OTHER' : 'VND-A',
                            subprocessorId: waiverMode === 'wrong-sub' ? 'sub-other' : 'sub-1',
                            controls: waiverMode === 'iso-only'
                              ? ['SUBPROCESSOR_ISO27001_BRIDGE']
                              : ['SUBPROCESSOR_ISO27001_BRIDGE', 'SUBPROCESSOR_SHARED_KMS_BRIDGE'],
                            cisoSigned: waiverMode !== 'missing-ciso',
                            dpoSigned: waiverMode !== 'missing-dpo',
                            issuedAtEpoch: waiverMode === 'future-issued' ? EPOCH + 1 : EPOCH - 10 * DAY,
                            expiresAtEpoch: waiverMode === 'expired'
                              ? EPOCH - 1
                              : waiverMode === 'duration-91d'
                                ? EPOCH + 81 * DAY
                                : EPOCH + 80 * DAY,
                          });
                        }

                        const dossier = {
                          vendorId: 'VND-A',
                          legalName: 'Suite A Vendor',
                          dataTier,
                          onboardingEpoch: EPOCH,
                          jurisdiction: 'DE',
                          registryStanding: 'ACTIVE',
                          sanctionsHit: false,
                          uboCoveragePct: 100,
                          unresolvedAdversePep: false,
                          encryptionAtRest: true,
                          tlsInTransit: primaryTls,
                          usesDedicatedKmsKey: primaryKms,
                          soc2Attestation: { verified: true, reportType: 'SOC2_TYPE_II', opinion: 'UNQUALIFIED', issuedAtEpoch: EPOCH - 30 * DAY },
                          penTestAttestation: { verified: true, issuedAtEpoch: EPOCH - 30 * DAY, openCritical: 0, openHigh: 0 },
                          subprocessors: [{
                            id: 'sub-1',
                            jurisdiction: 'US',
                            depth: subDepth,
                            dpaSigned: subDpa,
                            transferMechanism: subTransfer,
                            assuranceCert: subCert,
                            sanctionsHit: false,
                            openCritical: 0,
                            openHigh: subHigh,
                            encryptionAtRest: true,
                            tlsInTransit: true,
                            usesDedicatedKmsKey: subKms,
                            undeclaredFourthParty: undeclared4th,
                          }],
                          waivers,
                        };

                        const sA = assertSolverMatchesOracle(dossier, RULES_EDITION_A, `A[${states}].A`);
                        const sB = assertSolverMatchesOracle(dossier, RULES_EDITION_B, `A[${states}].B`);
                        if (sA.verdict !== sB.verdict) divergent++;
                        states++;
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }

  assert.equal(states, 23_040);
  assert.ok(divergent > 0, 'Suite A must exhibit Edition A vs Edition B divergence');
});

test('Exhaustive Suite B (34,560 states / 69,120 dual-edition checks): KYB standing, UBO coverage, sanctions, prohibited jurisdictions, SOC2 opinion, CVEs & transfer mechanisms match oracle with 0 mismatches', () => {
  let states = 0;

  for (const standing of ['ACTIVE', 'SUSPENDED']) {
    for (const uboPct of [100, 75]) {
      for (const primaryJur of ['DE', 'US', 'IR']) {
        for (const subJur of ['DE', 'KP']) {
          for (const sancMode of ['clean', 'primary-sanction', 'sub-sanction', 'adverse-pep']) {
            for (const soc2Opinion of ['UNQUALIFIED', 'QUALIFIED']) {
              for (const primaryCrit of [0, 1]) {
                for (const subCert of ['SOC2_TYPE_II', 'ISO_27001', 'NONE']) {
                  for (const waiverState of ['none', 'valid-90d', 'valid-iso-only', 'expired', 'single-sig']) {
                    for (const transferMech of ['ADEQUACY', 'DPF_CERTIFIED', 'UNVERIFIED']) {
                      for (const encAtRest of [true, false]) {
                        const waivers = waiverState === 'none' ? [] : [{
                          id: 'WVR-B-1',
                          vendorId: 'VND-B',
                          subprocessorId: 'sub-b',
                          controls: waiverState === 'valid-iso-only'
                            ? ['SUBPROCESSOR_ISO27001_BRIDGE']
                            : ['SUBPROCESSOR_ISO27001_BRIDGE', 'SUBPROCESSOR_SHARED_KMS_BRIDGE'],
                          cisoSigned: true,
                          dpoSigned: waiverState !== 'single-sig',
                          issuedAtEpoch: EPOCH - 5 * DAY,
                          expiresAtEpoch: waiverState === 'expired' ? EPOCH - 1 : EPOCH + 85 * DAY,
                        }];

                        const dossier = {
                          vendorId: 'VND-B',
                          legalName: 'Suite B Vendor',
                          dataTier: 'CONFIDENTIAL_PII',
                          onboardingEpoch: EPOCH,
                          jurisdiction: primaryJur,
                          registryStanding: standing,
                          sanctionsHit: sancMode === 'primary-sanction',
                          uboCoveragePct: uboPct,
                          unresolvedAdversePep: sancMode === 'adverse-pep',
                          encryptionAtRest: encAtRest,
                          tlsInTransit: true,
                          usesDedicatedKmsKey: true,
                          soc2Attestation: { verified: true, reportType: 'SOC2_TYPE_II', opinion: soc2Opinion, issuedAtEpoch: EPOCH - 10 * DAY },
                          penTestAttestation: { verified: true, issuedAtEpoch: EPOCH - 10 * DAY, openCritical: primaryCrit, openHigh: 0 },
                          subprocessors: [{
                            id: 'sub-b',
                            jurisdiction: subJur,
                            depth: 1,
                            dpaSigned: true,
                            transferMechanism: transferMech,
                            assuranceCert: subCert,
                            sanctionsHit: sancMode === 'sub-sanction',
                            openCritical: 0,
                            openHigh: 0,
                            encryptionAtRest: true,
                            tlsInTransit: true,
                            usesDedicatedKmsKey: false,
                            undeclaredFourthParty: false,
                          }],
                          waivers,
                        };

                        assertSolverMatchesOracle(dossier, RULES_EDITION_A, `B[${states}].A`);
                        assertSolverMatchesOracle(dossier, RULES_EDITION_B, `B[${states}].B`);
                        states++;
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }

  assert.equal(states, 34_560);
});

test('Exhaustive Suite C (4,608 states / 9,216 dual-edition checks): SOC2 & Pen-Test expiry boundaries (365d vs 365d+1s), waiver expiry t-1/t/t+1, duration 90d vs 90d+1s & precedence invariants match oracle with 0 mismatches', () => {
  let states = 0;

  function makeAtt(mode, extra) {
    if (mode === 'fresh') return { verified: true, issuedAtEpoch: EPOCH - 10 * DAY, ...extra };
    if (mode === 'exact-365d') return { verified: true, issuedAtEpoch: EPOCH - 365 * DAY, ...extra };
    if (mode === 'expired-365d+1s') return { verified: true, issuedAtEpoch: EPOCH - (365 * DAY + 1), ...extra };
    return { verified: false, issuedAtEpoch: EPOCH - 10 * DAY, ...extra };
  }

  for (const soc2Mode of ['fresh', 'exact-365d', 'expired-365d+1s', 'unverified']) {
    for (const ptMode of ['fresh', 'exact-365d', 'expired-365d+1s', 'unverified']) {
      for (const sanctionsHit of [false, true]) {
        for (const dpaSigned of [true, false]) {
          for (const openHigh of [0, 1]) {
            for (const subCert of ['SOC2_TYPE_II', 'ISO_27001', 'NONE']) {
              for (const subKms of [true, false]) {
                for (const expDelta of [-1, 0, 1]) {
                  for (const durOver of [false, true]) {
                    const expiresAt = EPOCH + expDelta;
                    const issuedAt = durOver ? expiresAt - (90 * DAY + 1) : expiresAt - 90 * DAY;
                    const dossier = {
                      vendorId: 'VND-C',
                      legalName: 'Suite C Vendor',
                      dataTier: 'CONFIDENTIAL_PII',
                      onboardingEpoch: EPOCH,
                      jurisdiction: 'DE',
                      registryStanding: 'ACTIVE',
                      sanctionsHit,
                      uboCoveragePct: 100,
                      unresolvedAdversePep: false,
                      encryptionAtRest: true,
                      tlsInTransit: true,
                      usesDedicatedKmsKey: true,
                      soc2Attestation: makeAtt(soc2Mode, { reportType: 'SOC2_TYPE_II', opinion: 'UNQUALIFIED' }),
                      penTestAttestation: makeAtt(ptMode, { openCritical: 0, openHigh }),
                      subprocessors: [{
                        id: 'sub-c',
                        jurisdiction: 'US',
                        depth: 1,
                        dpaSigned,
                        transferMechanism: 'SCC_2021',
                        assuranceCert: subCert,
                        sanctionsHit: false,
                        openCritical: 0,
                        openHigh: 0,
                        encryptionAtRest: true,
                        tlsInTransit: true,
                        usesDedicatedKmsKey: subKms,
                        undeclaredFourthParty: false,
                      }],
                      waivers: [{
                        id: 'WVR-C-1',
                        vendorId: 'VND-C',
                        subprocessorId: 'sub-c',
                        controls: ['SUBPROCESSOR_ISO27001_BRIDGE', 'SUBPROCESSOR_SHARED_KMS_BRIDGE'],
                        cisoSigned: true,
                        dpoSigned: true,
                        issuedAtEpoch: issuedAt,
                        expiresAtEpoch: expiresAt,
                      }],
                    };

                    const sA = assertSolverMatchesOracle(dossier, RULES_EDITION_A, `C[${states}].A`);
                    const sB = assertSolverMatchesOracle(dossier, RULES_EDITION_B, `C[${states}].B`);

                    const attBad = soc2Mode === 'expired-365d+1s' || soc2Mode === 'unverified' || ptMode === 'expired-365d+1s' || ptMode === 'unverified';
                    if (attBad) {
                      assert.equal(sA.verdict, 'ABSTAIN');
                      assert.equal(sB.verdict, 'ABSTAIN');
                    } else if (sanctionsHit) {
                      assert.equal(sA.verdict, 'DENY_SANCTIONS_KYB');
                      assert.equal(sB.verdict, 'DENY_SANCTIONS_KYB');
                    } else if (!dpaSigned) {
                      assert.equal(sA.verdict, 'DENY_DATA_RESIDENCY');
                      assert.equal(sB.verdict, 'DENY_DATA_RESIDENCY');
                    } else if (subCert === 'NONE') {
                      assert.equal(sB.approved, false);
                    }
                    states++;
                  }
                }
              }
            }
          }
        }
      }
    }
  }

  assert.equal(states, 4_608);
});

test('Parser, solver, and receipt extractor fail closed on prototype keys, malformed inputs, future attestations, and adversarial receipt mutations', async () => {
  const protoDossier = {
    vendorId: '__proto__',
    legalName: 'constructor',
    dataTier: 'CONFIDENTIAL_PII',
    onboardingEpoch: EPOCH,
    jurisdiction: 'DE',
    registryStanding: 'ACTIVE',
    sanctionsHit: false,
    uboCoveragePct: 100,
    unresolvedAdversePep: false,
    encryptionAtRest: true,
    tlsInTransit: true,
    usesDedicatedKmsKey: true,
    soc2Attestation: { verified: true, reportType: 'SOC2_TYPE_II', opinion: 'UNQUALIFIED', issuedAtEpoch: EPOCH - 10 },
    penTestAttestation: { verified: true, issuedAtEpoch: EPOCH - 10, openCritical: 0, openHigh: 0 },
    subprocessors: [{
      id: 'toString',
      jurisdiction: 'DE',
      depth: 1,
      dpaSigned: true,
      transferMechanism: 'ADEQUACY',
      assuranceCert: 'SOC2_TYPE_II',
      sanctionsHit: false,
      openCritical: 0,
      openHigh: 0,
      encryptionAtRest: true,
      tlsInTransit: true,
      usesDedicatedKmsKey: true,
      undeclaredFourthParty: false,
    }],
    waivers: [],
  };
  assert.equal(assertSolverMatchesOracle(protoDossier, RULES_EDITION_A, 'proto').verdict, 'APPROVE');

  const futureSoc2 = { ...protoDossier, soc2Attestation: { ...protoDossier.soc2Attestation, issuedAtEpoch: EPOCH + 1 } };
  assert.equal(assertSolverMatchesOracle(futureSoc2, RULES_EDITION_B, 'future-soc2').verdict, 'ABSTAIN');

  const futurePt = { ...protoDossier, penTestAttestation: { ...protoDossier.penTestAttestation, issuedAtEpoch: EPOCH + 1 } };
  assert.equal(assertSolverMatchesOracle(futurePt, RULES_EDITION_B, 'future-pt').verdict, 'ABSTAIN');

  assert.throws(() => parseRuleChunk(''), /non-empty string/);
  assert.throws(() => parseRuleChunk('RULE_ID: x\nRULE_ID: y\nEDITION_ID: z'), /Duplicate directive/);
  assert.throws(() => evaluateVendorDossier({ ...protoDossier, dataTier: 'UNKNOWN_TIER' }, RULES_EDITION_A), /dataTier invalid/);

  const [packA, packB, bundleARaw, bundleBPartialRaw, bundleAKybRaw, pins] = await Promise.all([
    readFile(path.join(PROOF_DIR, 'edition-a.v5')),
    readFile(path.join(PROOF_DIR, 'edition-b.v5')),
    readFile(path.join(PROOF_DIR, 'edition-a.receipt.json'), 'utf8'),
    readFile(path.join(PROOF_DIR, 'edition-b-partial.receipt.json'), 'utf8'),
    readFile(path.join(PROOF_DIR, 'edition-a-kyb-only.receipt.json'), 'utf8'),
    readFile(path.join(PROOF_DIR, 'pins.json'), 'utf8').then(JSON.parse),
  ]);

  const bundleA = JSON.parse(bundleARaw);
  const bundleBPartial = JSON.parse(bundleBPartialRaw);
  const bundleAKyb = JSON.parse(bundleAKybRaw);

  const okA = extractRulesFromReceipt({
    bundle: bundleA,
    packBytes: packA,
    expectedPin: { edition: 'edition-a', sha256: pins.editions['edition-a'].sha256, stateRoot: pins.editions['edition-a'].stateRoot },
    expectedQuery: CANONICAL_QUERY,
  });
  assert.equal(okA.ok, true);
  assert.equal(okA.retrievedRuleIds.length, 4);

  const partial = extractRulesFromReceipt({ bundle: bundleBPartial, packBytes: packB, expectedQuery: CANONICAL_QUERY });
  assert.equal(partial.ok, false);
  assert.equal(partial.reason, 'MISSING_REQUIRED_RULE');

  const crossQ = extractRulesFromReceipt({ bundle: bundleAKyb, packBytes: packA, expectedQuery: CANONICAL_QUERY });
  assert.equal(crossQ.ok, false);
  assert.equal(crossQ.reason, 'QUERY_MISMATCH');

  const crossOwn = extractRulesFromReceipt({ bundle: bundleAKyb, packBytes: packA, expectedQuery: CROSS_QUESTION_QUERY });
  assert.equal(crossOwn.ok, false);
  assert.equal(crossOwn.reason, 'MISSING_REQUIRED_RULE');

  const swap = extractRulesFromReceipt({
    bundle: bundleA,
    packBytes: packA,
    expectedPin: { edition: 'edition-b', sha256: pins.editions['edition-b'].sha256, stateRoot: pins.editions['edition-b'].stateRoot },
  });
  assert.equal(swap.reason, 'PIN_EDITION_MISMATCH');

  const badMatch = structuredClone(bundleA);
  badMatch.receipt.match = 'any';
  assert.equal(extractRulesFromReceipt({ bundle: badMatch, packBytes: packA }).reason, 'MATCH_MODE_MISMATCH');

  const trunc = structuredClone(bundleA);
  trunc.receipt.returned[0].end -= 1;
  assert.equal(extractRulesFromReceipt({ bundle: trunc, packBytes: packA }).reason, 'TRUNCATED_OBJECT_SPAN');

  const dup = structuredClone(bundleA);
  dup.receipt.returned[1] = { ...dup.receipt.returned[0] };
  assert.equal(extractRulesFromReceipt({ bundle: dup, packBytes: packA }).reason, 'DUPLICATE_RETURNED_SPAN');

  const corrupt = Buffer.from(packA);
  corrupt[0] ^= 0xff;
  assert.equal(extractRulesFromReceipt({ bundle: bundleA, packBytes: corrupt }).reason, 'PACK_MOUNT_FAILED');
});
