# Edition A -- Zero Waivers & Strict Verdict Precedence (kyb-zero-waiver-2026)

Enterprise kyb vendor security subprocessor onboarding policy rule for compensating-control risk waivers, attestation freshness enforcement, and fail-closed onboarding verdicts.
Every enterprise kyb vendor security subprocessor onboarding policy rule gate must abstain when required rule chunks are omitted or assurance attestations are expired or unverified.

RULE_ID: waivers-and-verdicts
EDITION_ID: kyb-zero-waiver-2026
ALLOW_RISK_WAIVERS: false
WAIVABLE_CONTROLS: NONE
REQUIRE_UNEXPIRED_WAIVER: true
REQUIRE_CISO_AND_DPO_DUAL_SIGNOFF: true
MAX_WAIVER_DURATION_DAYS: 90
VERDICT_SET: APPROVE,APPROVE_WITH_WAIVER,DENY_SANCTIONS_KYB,DENY_DATA_RESIDENCY,DENY_SECURITY_ASSURANCE,DENY_SUBPROCESSOR_CHAIN,DENY_KMS_ENCRYPTION,ABSTAIN

Precedence: DENY_SANCTIONS_KYB > DENY_DATA_RESIDENCY > DENY_SECURITY_ASSURANCE > DENY_SUBPROCESSOR_CHAIN > DENY_KMS_ENCRYPTION > APPROVE_WITH_WAIVER > APPROVE. A receipt is an integrity check; it does not mean a claim is proven.
