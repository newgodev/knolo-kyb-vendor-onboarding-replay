// Deterministic Enterprise KYB, Third-Party Vendor Security & Subprocessor
// Onboarding Policy Solver. Enforces SOC 2 Type II / Pen-Test attestation
// freshness abstention, UBO/sanctions/jurisdiction screening, cross-border
// residency & DPA checks, subprocessor chain controls, KMS isolation,
// dual-signed 90-day CISO+DPO bridge waivers, and strict 8-tier precedence.
// Apache-2.0.

const DAY_SEC = 86400;
const VALID_DATA_TIERS = new Set(['STANDARD', 'CONFIDENTIAL_PII', 'RESTRICTED_REGULATED']);

export function normalizeCode(raw) {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    throw new Error(`Invalid code token "${String(raw)}"`);
  }
  return raw.trim().toUpperCase();
}

function assertBool(v, name) {
  if (typeof v !== 'boolean') throw new Error(`${name} must be boolean`);
}

function assertNonEmptyStr(v, name) {
  if (typeof v !== 'string' || v.trim().length === 0) throw new Error(`${name} must be non-empty string`);
}

function assertSafeNonNegInt(v, name) {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) {
    throw new Error(`${name} must be non-negative safe integer, got ${String(v)}`);
  }
}

export function validateRules(rules) {
  if (!rules || typeof rules !== 'object' || Array.isArray(rules)) throw new Error('Policy rules object required');
  for (const k of [
    'forbidSanctionedEntity', 'forbidProhibitedJurisdictions', 'requireActiveRegistryStanding',
    'requireUboDisclosure', 'forbidUnresolvedAdversePep', 'requireSoc2Type2Primary',
    'requireUnqualifiedSoc2Opinion', 'requireEncryptionAtRest', 'requireTlsInTransit',
    'requireDedicatedKmsForRestricted', 'evaluateSubprocessors', 'requireSubprocessorDpa',
    'requireSubprocessorSoc2ForPii', 'requireSubprocessorDedicatedKms', 'forbidUndeclaredFourthParties',
    'allowRiskWaivers', 'requireUnexpiredWaiver', 'requireCisoAndDpoDualSignoff',
  ]) {
    assertBool(rules[k], `rules.${k}`);
  }
  for (const k of ['prohibitedJurisdictions', 'allowedTransferMechanisms', 'waivableControls']) {
    if (!Array.isArray(rules[k])) throw new Error(`rules.${k} must be array`);
  }
  for (const k of [
    'minUboCoveragePct', 'uboThresholdPct', 'maxOpenCriticalVulns', 'maxOpenHighVulns',
    'maxSoc2AttestationAgeDays', 'maxPenTestAttestationAgeDays', 'maxSubprocessorDepth',
    'maxWaiverDurationDays',
  ]) {
    assertSafeNonNegInt(rules[k], `rules.${k}`);
  }
}

export function validateDossier(dossier) {
  if (!dossier || typeof dossier !== 'object' || Array.isArray(dossier)) {
    throw new Error('Vendor dossier object required');
  }
  assertNonEmptyStr(dossier.vendorId, 'dossier.vendorId');
  assertNonEmptyStr(dossier.legalName, 'dossier.legalName');
  if (!VALID_DATA_TIERS.has(dossier.dataTier)) {
    throw new Error(`dossier.dataTier invalid: "${String(dossier.dataTier)}"`);
  }
  assertSafeNonNegInt(dossier.onboardingEpoch, 'dossier.onboardingEpoch');
  assertNonEmptyStr(dossier.jurisdiction, 'dossier.jurisdiction');
  assertNonEmptyStr(dossier.registryStanding, 'dossier.registryStanding');
  assertBool(dossier.sanctionsHit, 'dossier.sanctionsHit');
  assertSafeNonNegInt(dossier.uboCoveragePct, 'dossier.uboCoveragePct');
  if (dossier.uboCoveragePct > 100) throw new Error('dossier.uboCoveragePct must be <= 100');
  assertBool(dossier.unresolvedAdversePep, 'dossier.unresolvedAdversePep');
  assertBool(dossier.encryptionAtRest, 'dossier.encryptionAtRest');
  assertBool(dossier.tlsInTransit, 'dossier.tlsInTransit');
  assertBool(dossier.usesDedicatedKmsKey, 'dossier.usesDedicatedKmsKey');
  if (!Array.isArray(dossier.subprocessors)) throw new Error('dossier.subprocessors must be array');
  if (!Array.isArray(dossier.waivers)) throw new Error('dossier.waivers must be array');

  const seenSubs = Object.create(null);
  for (let i = 0; i < dossier.subprocessors.length; i++) {
    const s = dossier.subprocessors[i];
    if (!s || typeof s !== 'object' || Array.isArray(s)) throw new Error(`subprocessors[${i}] must be object`);
    assertNonEmptyStr(s.id, `subprocessors[${i}].id`);
    if (Object.prototype.hasOwnProperty.call(seenSubs, s.id)) {
      throw new Error(`Duplicate subprocessor id "${s.id}"`);
    }
    seenSubs[s.id] = true;
    assertNonEmptyStr(s.jurisdiction, `subprocessors[${i}].jurisdiction`);
    assertSafeNonNegInt(s.depth, `subprocessors[${i}].depth`);
    assertBool(s.dpaSigned, `subprocessors[${i}].dpaSigned`);
    assertNonEmptyStr(s.transferMechanism, `subprocessors[${i}].transferMechanism`);
    assertNonEmptyStr(s.assuranceCert, `subprocessors[${i}].assuranceCert`);
    assertBool(s.sanctionsHit, `subprocessors[${i}].sanctionsHit`);
    assertSafeNonNegInt(s.openCritical, `subprocessors[${i}].openCritical`);
    assertSafeNonNegInt(s.openHigh, `subprocessors[${i}].openHigh`);
    assertBool(s.encryptionAtRest, `subprocessors[${i}].encryptionAtRest`);
    assertBool(s.tlsInTransit, `subprocessors[${i}].tlsInTransit`);
    assertBool(s.usesDedicatedKmsKey, `subprocessors[${i}].usesDedicatedKmsKey`);
    assertBool(s.undeclaredFourthParty, `subprocessors[${i}].undeclaredFourthParty`);
  }

  const seenWaivers = Object.create(null);
  for (let i = 0; i < dossier.waivers.length; i++) {
    const w = dossier.waivers[i];
    if (!w || typeof w !== 'object' || Array.isArray(w)) throw new Error(`waivers[${i}] must be object`);
    assertNonEmptyStr(w.id, `waivers[${i}].id`);
    if (Object.prototype.hasOwnProperty.call(seenWaivers, w.id)) {
      throw new Error(`Duplicate waiver id "${w.id}"`);
    }
    seenWaivers[w.id] = true;
    assertNonEmptyStr(w.vendorId, `waivers[${i}].vendorId`);
    assertNonEmptyStr(w.subprocessorId, `waivers[${i}].subprocessorId`);
    if (!Array.isArray(w.controls)) throw new Error(`waivers[${i}].controls must be array`);
    assertBool(w.cisoSigned, `waivers[${i}].cisoSigned`);
    assertBool(w.dpoSigned, `waivers[${i}].dpoSigned`);
    assertSafeNonNegInt(w.issuedAtEpoch, `waivers[${i}].issuedAtEpoch`);
    assertSafeNonNegInt(w.expiresAtEpoch, `waivers[${i}].expiresAtEpoch`);
  }
}

function checkAttestationFreshness(att, label, onboardingEpoch, maxAgeDays) {
  if (!att || typeof att !== 'object' || Array.isArray(att) || att.verified !== true) {
    return `${label} attestation is unverified (verified !== true)`;
  }
  if (typeof att.issuedAtEpoch !== 'number' || !Number.isSafeInteger(att.issuedAtEpoch) || att.issuedAtEpoch < 0) {
    return `${label} attestation has invalid issuedAtEpoch`;
  }
  const ageSec = onboardingEpoch - att.issuedAtEpoch;
  if (ageSec < 0) {
    return `${label} attestation issuedAtEpoch is in the future (${-ageSec}s ahead)`;
  }
  const maxSec = maxAgeDays * DAY_SEC;
  if (ageSec > maxSec) {
    return `${label} attestation is expired (${ageSec}s > max ${maxSec}s / ${maxAgeDays}d)`;
  }
  return null;
}

export function evaluateVendorDossier(dossier, rules) {
  validateRules(rules);
  validateDossier(dossier);

  // 1. Fail-closed SOC 2 Type II & Pen-Test attestation freshness predicate gate
  const soc2Err = checkAttestationFreshness(
    dossier.soc2Attestation,
    'SOC 2 Type II',
    dossier.onboardingEpoch,
    rules.maxSoc2AttestationAgeDays
  );
  const ptErr = soc2Err ? null : checkAttestationFreshness(
    dossier.penTestAttestation,
    'Penetration test',
    dossier.onboardingEpoch,
    rules.maxPenTestAttestationAgeDays
  );
  if (soc2Err || ptErr) {
    return {
      vendorId: dossier.vendorId,
      editionId: rules.editionId ?? 'custom',
      verdict: 'ABSTAIN',
      reason: 'EXPIRED_OR_UNVERIFIED_ATTESTATION',
      detail: soc2Err || ptErr,
      approved: false,
      blockingCount: 0,
      appliedWaiverIds: [],
      counts: {
        sanctionsKyb: 0,
        dataResidency: 0,
        securityAssurance: 0,
        subprocessorChain: 0,
        kmsEncryption: 0,
        waived: 0,
      },
      findings: {
        sanctionsKyb: [],
        dataResidency: [],
        securityAssurance: [],
        subprocessorChain: [],
        kmsEncryption: [],
        waived: [],
      },
      evaluatedSubprocessors: [],
    };
  }

  const sanctionsKyb = [];
  const dataResidency = [];
  const securityAssurance = [];
  const subprocessorChain = [];
  const kmsEncryption = [];
  const waived = [];
  const appliedWaiverSet = new Set();

  const prohibitedSet = new Set(rules.prohibitedJurisdictions.map(normalizeCode));
  const allowedTransferSet = new Set(rules.allowedTransferMechanisms.map(normalizeCode));
  const waivableSet = new Set(rules.waivableControls);

  const sortedWaivers = [...dossier.waivers].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const maxWaiverSec = rules.maxWaiverDurationDays * DAY_SEC;

  function findWaiver(subId, controlId) {
    if (!rules.allowRiskWaivers || !waivableSet.has(controlId)) return null;
    for (let i = 0; i < sortedWaivers.length; i++) {
      const w = sortedWaivers[i];
      const dualOk = w.cisoSigned && (!rules.requireCisoAndDpoDualSignoff || w.dpoSigned);
      const spanOk = w.expiresAtEpoch >= w.issuedAtEpoch && (w.expiresAtEpoch - w.issuedAtEpoch) <= maxWaiverSec;
      const timeOk = !rules.requireUnexpiredWaiver || (w.issuedAtEpoch <= dossier.onboardingEpoch && w.expiresAtEpoch >= dossier.onboardingEpoch);
      if (
        dualOk &&
        spanOk &&
        timeOk &&
        w.vendorId === dossier.vendorId &&
        w.subprocessorId === subId &&
        w.controls.includes(controlId)
      ) {
        return w;
      }
    }
    return null;
  }

  // 2. Primary KYB & Sanctions screening (never waivable)
  const primaryJur = normalizeCode(dossier.jurisdiction);
  if (rules.forbidSanctionedEntity && dossier.sanctionsHit) {
    sanctionsKyb.push({ target: 'primary', code: 'PRIMARY_SANCTIONED_ENTITY', detail: `Vendor ${dossier.vendorId} matched sanctions screening` });
  }
  if (rules.forbidProhibitedJurisdictions && prohibitedSet.has(primaryJur)) {
    sanctionsKyb.push({ target: 'primary', code: 'PRIMARY_PROHIBITED_JURISDICTION', detail: `Vendor jurisdiction ${primaryJur} is prohibited` });
  }
  if (rules.requireActiveRegistryStanding && dossier.registryStanding !== 'ACTIVE') {
    sanctionsKyb.push({ target: 'primary', code: 'INACTIVE_REGISTRY_STANDING', detail: `Registry standing is "${dossier.registryStanding}" (required ACTIVE)` });
  }
  if (rules.requireUboDisclosure && dossier.uboCoveragePct < rules.minUboCoveragePct) {
    sanctionsKyb.push({ target: 'primary', code: 'INCOMPLETE_UBO_DISCLOSURE', detail: `UBO coverage ${dossier.uboCoveragePct}% < required ${rules.minUboCoveragePct}%` });
  }
  if (rules.forbidUnresolvedAdversePep && dossier.unresolvedAdversePep) {
    sanctionsKyb.push({ target: 'primary', code: 'UNRESOLVED_ADVERSE_PEP', detail: 'Vendor has unresolved adverse PEP finding' });
  }

  // 3. Primary security assurance & KMS encryption (never waivable)
  const soc2 = dossier.soc2Attestation;
  const pt = dossier.penTestAttestation;
  if (rules.requireSoc2Type2Primary && soc2.reportType !== 'SOC2_TYPE_II') {
    securityAssurance.push({ target: 'primary', code: 'PRIMARY_MISSING_SOC2_TYPE2', detail: `Primary report type "${String(soc2.reportType)}" is not SOC2_TYPE_II` });
  }
  if (rules.requireUnqualifiedSoc2Opinion && soc2.opinion !== 'UNQUALIFIED') {
    securityAssurance.push({ target: 'primary', code: 'PRIMARY_QUALIFIED_SOC2_OPINION', detail: `SOC 2 opinion "${String(soc2.opinion)}" is not UNQUALIFIED` });
  }
  if (pt.openCritical > rules.maxOpenCriticalVulns) {
    securityAssurance.push({ target: 'primary', code: 'PRIMARY_OPEN_CRITICAL_VULNS', detail: `Pen-test has ${pt.openCritical} open Critical vulnerabilities (max ${rules.maxOpenCriticalVulns})` });
  }
  if (pt.openHigh > rules.maxOpenHighVulns) {
    securityAssurance.push({ target: 'primary', code: 'PRIMARY_OPEN_HIGH_VULNS', detail: `Pen-test has ${pt.openHigh} open High vulnerabilities (max ${rules.maxOpenHighVulns})` });
  }
  if (rules.requireEncryptionAtRest && !dossier.encryptionAtRest) {
    kmsEncryption.push({ target: 'primary', code: 'PRIMARY_NO_ENCRYPTION_AT_REST', detail: 'Primary vendor lacks encryption at rest' });
  }
  if (rules.requireTlsInTransit && !dossier.tlsInTransit) {
    kmsEncryption.push({ target: 'primary', code: 'PRIMARY_NO_TLS_IN_TRANSIT', detail: 'Primary vendor lacks TLS in transit' });
  }
  if (rules.requireDedicatedKmsForRestricted && dossier.dataTier === 'RESTRICTED_REGULATED' && !dossier.usesDedicatedKmsKey) {
    kmsEncryption.push({ target: 'primary', code: 'PRIMARY_SHARED_KMS_RESTRICTED', detail: 'RESTRICTED_REGULATED tier forbids shared KMS on primary vendor' });
  }

  // 4. Evaluate declared subprocessor chain
  const evaluatedSubprocessors = [];
  const isPiiOrRestricted = dossier.dataTier === 'CONFIDENTIAL_PII' || dossier.dataTier === 'RESTRICTED_REGULATED';

  if (rules.evaluateSubprocessors) {
    const sortedSubs = [...dossier.subprocessors].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    for (const sub of sortedSubs) {
      const subJur = normalizeCode(sub.jurisdiction);
      const transfer = normalizeCode(sub.transferMechanism);
      evaluatedSubprocessors.push({
        id: sub.id,
        legalName: sub.legalName || sub.id,
        jurisdiction: subJur,
        depth: sub.depth,
        dpaSigned: sub.dpaSigned,
        transferMechanism: transfer,
        assuranceCert: sub.assuranceCert,
        usesDedicatedKmsKey: sub.usesDedicatedKmsKey,
      });

      if (rules.forbidSanctionedEntity && sub.sanctionsHit) {
        sanctionsKyb.push({ target: sub.id, code: 'SUBPROCESSOR_SANCTIONED', detail: `Subprocessor ${sub.id} matched sanctions screening` });
      }
      if (rules.forbidProhibitedJurisdictions && prohibitedSet.has(subJur)) {
        sanctionsKyb.push({ target: sub.id, code: 'SUBPROCESSOR_PROHIBITED_JURISDICTION', detail: `Subprocessor ${sub.id} resides in prohibited jurisdiction ${subJur}` });
      }

      if (rules.requireSubprocessorDpa && !sub.dpaSigned) {
        dataResidency.push({ target: sub.id, code: 'SUBPROCESSOR_MISSING_DPA', detail: `Subprocessor ${sub.id} lacks signed DPA` });
      }
      if (!allowedTransferSet.has(transfer)) {
        dataResidency.push({ target: sub.id, code: 'DISALLOWED_TRANSFER_MECHANISM', detail: `Subprocessor ${sub.id} uses unapproved transfer mechanism ${transfer}` });
      }

      if (sub.openCritical > rules.maxOpenCriticalVulns) {
        securityAssurance.push({ target: sub.id, code: 'SUBPROCESSOR_OPEN_CRITICAL_VULNS', detail: `Subprocessor ${sub.id} has ${sub.openCritical} open Critical vulnerabilities` });
      }
      if (sub.openHigh > rules.maxOpenHighVulns) {
        securityAssurance.push({ target: sub.id, code: 'SUBPROCESSOR_OPEN_HIGH_VULNS', detail: `Subprocessor ${sub.id} has ${sub.openHigh} open High vulnerabilities` });
      }

      if (sub.depth > rules.maxSubprocessorDepth) {
        subprocessorChain.push({ target: sub.id, code: 'SUBPROCESSOR_DEPTH_EXCEEDED', detail: `Subprocessor ${sub.id} depth ${sub.depth} exceeds max ${rules.maxSubprocessorDepth}` });
      }
      if (rules.forbidUndeclaredFourthParties && sub.undeclaredFourthParty) {
        subprocessorChain.push({ target: sub.id, code: 'UNDECLARED_FOURTH_PARTY', detail: `Subprocessor ${sub.id} delegates to undeclared fourth party` });
      }
      if (rules.requireSubprocessorSoc2ForPii && isPiiOrRestricted && sub.assuranceCert !== 'SOC2_TYPE_II') {
        const canBridge = sub.assuranceCert === 'ISO_27001' && dossier.dataTier === 'CONFIDENTIAL_PII';
        const hit = canBridge ? findWaiver(sub.id, 'SUBPROCESSOR_ISO27001_BRIDGE') : null;
        if (hit) {
          appliedWaiverSet.add(hit.id);
          waived.push({ target: sub.id, control: 'SUBPROCESSOR_ISO27001_BRIDGE', waiverId: hit.id, detail: `Subprocessor ${sub.id} ISO_27001 bridge waived by ${hit.id}` });
        } else {
          subprocessorChain.push({ target: sub.id, code: 'SUBPROCESSOR_MISSING_SOC2', detail: `Subprocessor ${sub.id} holds ${sub.assuranceCert} (SOC2_TYPE_II required for ${dossier.dataTier})` });
        }
      }

      if (rules.requireEncryptionAtRest && !sub.encryptionAtRest) {
        kmsEncryption.push({ target: sub.id, code: 'SUBPROCESSOR_NO_ENCRYPTION_AT_REST', detail: `Subprocessor ${sub.id} lacks encryption at rest` });
      }
      if (rules.requireTlsInTransit && !sub.tlsInTransit) {
        kmsEncryption.push({ target: sub.id, code: 'SUBPROCESSOR_NO_TLS_IN_TRANSIT', detail: `Subprocessor ${sub.id} lacks TLS in transit` });
      }
      if (rules.requireSubprocessorDedicatedKms && !sub.usesDedicatedKmsKey) {
        const canBridgeKms = dossier.dataTier !== 'RESTRICTED_REGULATED';
        const hit = canBridgeKms ? findWaiver(sub.id, 'SUBPROCESSOR_SHARED_KMS_BRIDGE') : null;
        if (hit) {
          appliedWaiverSet.add(hit.id);
          waived.push({ target: sub.id, control: 'SUBPROCESSOR_SHARED_KMS_BRIDGE', waiverId: hit.id, detail: `Subprocessor ${sub.id} shared KMS waived by ${hit.id}` });
        } else {
          kmsEncryption.push({ target: sub.id, code: 'SUBPROCESSOR_SHARED_KMS', detail: `Subprocessor ${sub.id} lacks dedicated KMS key isolation` });
        }
      }
    }
  }

  const appliedWaiverIds = Array.from(appliedWaiverSet).sort();
  let verdict;
  if (sanctionsKyb.length > 0) verdict = 'DENY_SANCTIONS_KYB';
  else if (dataResidency.length > 0) verdict = 'DENY_DATA_RESIDENCY';
  else if (securityAssurance.length > 0) verdict = 'DENY_SECURITY_ASSURANCE';
  else if (subprocessorChain.length > 0) verdict = 'DENY_SUBPROCESSOR_CHAIN';
  else if (kmsEncryption.length > 0) verdict = 'DENY_KMS_ENCRYPTION';
  else if (appliedWaiverIds.length > 0) verdict = 'APPROVE_WITH_WAIVER';
  else verdict = 'APPROVE';

  const blockingCount =
    sanctionsKyb.length +
    dataResidency.length +
    securityAssurance.length +
    subprocessorChain.length +
    kmsEncryption.length;

  return {
    vendorId: dossier.vendorId,
    editionId: rules.editionId ?? 'custom',
    verdict,
    reason: null,
    detail: null,
    approved: verdict === 'APPROVE' || verdict === 'APPROVE_WITH_WAIVER',
    blockingCount,
    appliedWaiverIds,
    counts: {
      sanctionsKyb: sanctionsKyb.length,
      dataResidency: dataResidency.length,
      securityAssurance: securityAssurance.length,
      subprocessorChain: subprocessorChain.length,
      kmsEncryption: kmsEncryption.length,
      waived: waived.length,
    },
    findings: {
      sanctionsKyb,
      dataResidency,
      securityAssurance,
      subprocessorChain,
      kmsEncryption,
      waived,
    },
    evaluatedSubprocessors,
  };
}
