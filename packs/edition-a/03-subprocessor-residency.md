# Edition A -- Subprocessor Chain & Cross-Border Residency Controls (kyb-zero-waiver-2026)

Enterprise kyb vendor security subprocessor onboarding policy rule governing downstream subprocessor chain depth, signed data processing agreements, legal transfer mechanisms, subprocessor assurance parity, and dedicated KMS isolation.

RULE_ID: subprocessor-residency
EDITION_ID: kyb-zero-waiver-2026
EVALUATE_SUBPROCESSORS: true
MAX_SUBPROCESSOR_DEPTH: 2
REQUIRE_SUBPROCESSOR_DPA: true
REQUIRE_SUBPROCESSOR_SOC2_FOR_PII: true
ALLOWED_TRANSFER_MECHANISMS: ADEQUACY,SCC_2021,DPF_CERTIFIED,BCR
REQUIRE_SUBPROCESSOR_DEDICATED_KMS: true
FORBID_UNDECLARED_FOURTH_PARTIES: true

Every declared subprocessor handling regulated or confidential PII workloads must hold a signed DPA, an approved cross-border transfer mechanism, SOC 2 Type II assurance, dedicated customer KMS isolation, and chain depth at most 2 with zero undeclared fourth parties.
