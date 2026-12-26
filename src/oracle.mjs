// Completely independent brute-force reference oracle for Enterprise KYB,
// Vendor Security & Subprocessor Onboarding Policy verification.
// Zero shared code or imports with src/solver.mjs.
// Apache-2.0.

function upCode(s) {
  return String(s).trim().toUpperCase();
}

export function oracleEvaluateVendorDossier(dossier, rules) {
  const SEC_PER_DAY = 86400;
  const sAtt = dossier.soc2Attestation;
  const pAtt = dossier.penTestAttestation;

  const sBad =
    !sAtt ||
    sAtt.verified !== true ||
    !Number.isSafeInteger(sAtt.issuedAtEpoch) ||
    sAtt.issuedAtEpoch < 0 ||
    sAtt.issuedAtEpoch > dossier.onboardingEpoch ||
    (dossier.onboardingEpoch - sAtt.issuedAtEpoch) > rules.maxSoc2AttestationAgeDays * SEC_PER_DAY;

  const pBad =
    !pAtt ||
    pAtt.verified !== true ||
    !Number.isSafeInteger(pAtt.issuedAtEpoch) ||
    pAtt.issuedAtEpoch < 0 ||
    pAtt.issuedAtEpoch > dossier.onboardingEpoch ||
    (dossier.onboardingEpoch - pAtt.issuedAtEpoch) > rules.maxPenTestAttestationAgeDays * SEC_PER_DAY;

  if (sBad || pBad) {
    return {
      verdict: 'ABSTAIN',
      reason: 'EXPIRED_OR_UNVERIFIED_ATTESTATION',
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
    };
  }

  const badJur = rules.prohibitedJurisdictions.map(upCode);
  const okTransfer = rules.allowedTransferMechanisms.map(upCode);

  let sanctionsKybCount = 0;
  let dataResidencyCount = 0;
  let securityAssuranceCount = 0;
  let subprocessorChainCount = 0;
  let kmsEncryptionCount = 0;
  let waivedCount = 0;
  const usedWaivers = new Set();

  function pickWaiver(subId, ctrl) {
    if (!rules.allowRiskWaivers || !rules.waivableControls.includes(ctrl)) return null;
    const matched = [];
    for (let i = 0; i < dossier.waivers.length; i++) {
      const w = dossier.waivers[i];
      const sigOk = w.cisoSigned === true && (!rules.requireCisoAndDpoDualSignoff || w.dpoSigned === true);
      const durOk = w.expiresAtEpoch >= w.issuedAtEpoch && (w.expiresAtEpoch - w.issuedAtEpoch) <= rules.maxWaiverDurationDays * SEC_PER_DAY;
      const activeOk = !rules.requireUnexpiredWaiver || (w.issuedAtEpoch <= dossier.onboardingEpoch && w.expiresAtEpoch >= dossier.onboardingEpoch);
      if (sigOk && durOk && activeOk && w.vendorId === dossier.vendorId && w.subprocessorId === subId && w.controls.includes(ctrl)) {
        matched.push(w.id);
      }
    }
    matched.sort();
    return matched.length > 0 ? matched[0] : null;
  }

  if (rules.forbidSanctionedEntity && dossier.sanctionsHit === true) sanctionsKybCount++;
  if (rules.forbidProhibitedJurisdictions && badJur.includes(upCode(dossier.jurisdiction))) sanctionsKybCount++;
  if (rules.requireActiveRegistryStanding && dossier.registryStanding !== 'ACTIVE') sanctionsKybCount++;
  if (rules.requireUboDisclosure && dossier.uboCoveragePct < rules.minUboCoveragePct) sanctionsKybCount++;
  if (rules.forbidUnresolvedAdversePep && dossier.unresolvedAdversePep === true) sanctionsKybCount++;

  if (rules.requireSoc2Type2Primary && sAtt.reportType !== 'SOC2_TYPE_II') securityAssuranceCount++;
  if (rules.requireUnqualifiedSoc2Opinion && sAtt.opinion !== 'UNQUALIFIED') securityAssuranceCount++;
  if (pAtt.openCritical > rules.maxOpenCriticalVulns) securityAssuranceCount++;
  if (pAtt.openHigh > rules.maxOpenHighVulns) securityAssuranceCount++;

  if (rules.requireEncryptionAtRest && dossier.encryptionAtRest !== true) kmsEncryptionCount++;
  if (rules.requireTlsInTransit && dossier.tlsInTransit !== true) kmsEncryptionCount++;
  if (rules.requireDedicatedKmsForRestricted && dossier.dataTier === 'RESTRICTED_REGULATED' && dossier.usesDedicatedKmsKey !== true) {
    kmsEncryptionCount++;
  }

  if (rules.evaluateSubprocessors) {
    const piiOrReg = dossier.dataTier === 'CONFIDENTIAL_PII' || dossier.dataTier === 'RESTRICTED_REGULATED';
    for (let i = 0; i < dossier.subprocessors.length; i++) {
      const sp = dossier.subprocessors[i];
      if (rules.forbidSanctionedEntity && sp.sanctionsHit === true) sanctionsKybCount++;
      if (rules.forbidProhibitedJurisdictions && badJur.includes(upCode(sp.jurisdiction))) sanctionsKybCount++;

      if (rules.requireSubprocessorDpa && sp.dpaSigned !== true) dataResidencyCount++;
      if (!okTransfer.includes(upCode(sp.transferMechanism))) dataResidencyCount++;

      if (sp.openCritical > rules.maxOpenCriticalVulns) securityAssuranceCount++;
      if (sp.openHigh > rules.maxOpenHighVulns) securityAssuranceCount++;

      if (sp.depth > rules.maxSubprocessorDepth) subprocessorChainCount++;
      if (rules.forbidUndeclaredFourthParties && sp.undeclaredFourthParty === true) subprocessorChainCount++;
      if (rules.requireSubprocessorSoc2ForPii && piiOrReg && sp.assuranceCert !== 'SOC2_TYPE_II') {
        const hit = (sp.assuranceCert === 'ISO_27001' && dossier.dataTier === 'CONFIDENTIAL_PII')
          ? pickWaiver(sp.id, 'SUBPROCESSOR_ISO27001_BRIDGE')
          : null;
        if (hit) { waivedCount++; usedWaivers.add(hit); }
        else subprocessorChainCount++;
      }

      if (rules.requireEncryptionAtRest && sp.encryptionAtRest !== true) kmsEncryptionCount++;
      if (rules.requireTlsInTransit && sp.tlsInTransit !== true) kmsEncryptionCount++;
      if (rules.requireSubprocessorDedicatedKms && sp.usesDedicatedKmsKey !== true) {
        const hit = dossier.dataTier !== 'RESTRICTED_REGULATED'
          ? pickWaiver(sp.id, 'SUBPROCESSOR_SHARED_KMS_BRIDGE')
          : null;
        if (hit) { waivedCount++; usedWaivers.add(hit); }
        else kmsEncryptionCount++;
      }
    }
  }

  const appliedWaiverIds = Array.from(usedWaivers).sort();
  let verdict;
  if (sanctionsKybCount > 0) verdict = 'DENY_SANCTIONS_KYB';
  else if (dataResidencyCount > 0) verdict = 'DENY_DATA_RESIDENCY';
  else if (securityAssuranceCount > 0) verdict = 'DENY_SECURITY_ASSURANCE';
  else if (subprocessorChainCount > 0) verdict = 'DENY_SUBPROCESSOR_CHAIN';
  else if (kmsEncryptionCount > 0) verdict = 'DENY_KMS_ENCRYPTION';
  else if (appliedWaiverIds.length > 0) verdict = 'APPROVE_WITH_WAIVER';
  else verdict = 'APPROVE';

  return {
    verdict,
    reason: null,
    approved: verdict === 'APPROVE' || verdict === 'APPROVE_WITH_WAIVER',
    blockingCount: sanctionsKybCount + dataResidencyCount + securityAssuranceCount + subprocessorChainCount + kmsEncryptionCount,
    appliedWaiverIds,
    counts: {
      sanctionsKyb: sanctionsKybCount,
      dataResidency: dataResidencyCount,
      securityAssurance: securityAssuranceCount,
      subprocessorChain: subprocessorChainCount,
      kmsEncryption: kmsEncryptionCount,
      waived: waivedCount,
    },
  };
}
