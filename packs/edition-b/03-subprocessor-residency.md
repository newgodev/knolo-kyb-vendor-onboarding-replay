# Edition B -- Subprocessor Chain & Cross-Border Residency Controls (kyb-tiered-waiver-2026)

Enterprise kyb vendor security subprocessor onboarding policy rule governing downstream subprocessor chain depth, signed data processing agreements, legal transfer mechanisms, subprocessor assurance parity, and dedicated KMS isolation.

RULE_ID: subprocessor-residency
EDITION_ID: kyb-tiered-waiver-2026
EVALUATE_SUBPROCESSORS: true
MAX_SUBPROCESSOR_DEPTH: 2
REQUIRE_SUBPROCESSOR_DPA: true
REQUIRE_SUBPROCESSOR_SOC2_FOR_PII: true
ALLOWED_TRANSFER_MECHANISMS: ADEQUACY,SCC_2021,DPF_CERTIFIED,BCR
REQUIRE_SUBPROCESSOR_DEDICATED_KMS: true
FORBID_UNDECLARED_FOURTH_PARTIES: true

Subprocessors require a signed DPA, approved transfer mechanism, depth at most 2, and zero undeclared fourth parties. Under Edition B, only ISO 27001 subprocessor bridge assurance on CONFIDENTIAL_PII and subprocessor shared KMS outside RESTRICTED_REGULATED tiers may use a dual-signed 90-day waiver.
