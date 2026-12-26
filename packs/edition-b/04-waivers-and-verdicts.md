# Edition B -- Scoped 90-Day CISO+DPO Bridge Waivers & Precedence (kyb-tiered-waiver-2026)

Enterprise kyb vendor security subprocessor onboarding policy rule for compensating-control risk waivers, attestation freshness enforcement, and fail-closed onboarding verdicts.
Every enterprise kyb vendor security subprocessor onboarding policy rule gate must abstain when required rule chunks are omitted or assurance attestations are expired or unverified.

RULE_ID: waivers-and-verdicts
EDITION_ID: kyb-tiered-waiver-2026
ALLOW_RISK_WAIVERS: true
WAIVABLE_CONTROLS: SUBPROCESSOR_ISO27001_BRIDGE,SUBPROCESSOR_SHARED_KMS_BRIDGE
REQUIRE_UNEXPIRED_WAIVER: true
REQUIRE_CISO_AND_DPO_DUAL_SIGNOFF: true
MAX_WAIVER_DURATION_DAYS: 90
VERDICT_SET: APPROVE,APPROVE_WITH_WAIVER,DENY_SANCTIONS_KYB,DENY_DATA_RESIDENCY,DENY_SECURITY_ASSURANCE,DENY_SUBPROCESSOR_CHAIN,DENY_KMS_ENCRYPTION,ABSTAIN

Only dual-signed (CISO + DPO), vendor-and-subprocessor-scoped, unexpired waivers of duration at most 90 days may bridge ISO 27001 subprocessor certification on CONFIDENTIAL_PII or subprocessor shared KMS outside RESTRICTED_REGULATED data. A receipt is an integrity check; it does not mean a claim is proven.
