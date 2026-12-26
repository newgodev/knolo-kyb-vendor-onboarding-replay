# Edition A -- SOC 2 Type II, Pen-Test & Encryption Assurance (kyb-zero-waiver-2026)

Enterprise kyb vendor security subprocessor onboarding policy rule governing primary vendor SOC 2 Type II attestation, external penetration testing, vulnerability thresholds, and cryptographic protection controls.

RULE_ID: security-assurance
EDITION_ID: kyb-zero-waiver-2026
REQUIRE_SOC2_TYPE2_PRIMARY: true
REQUIRE_UNQUALIFIED_SOC2_OPINION: true
MAX_OPEN_CRITICAL_VULNS: 0
MAX_OPEN_HIGH_VULNS: 0
REQUIRE_ENCRYPTION_AT_REST: true
REQUIRE_TLS_IN_TRANSIT: true
REQUIRE_DEDICATED_KMS_FOR_RESTRICTED: true
MAX_SOC2_ATTESTATION_AGE_DAYS: 365
MAX_PENTEST_ATTESTATION_AGE_DAYS: 365

Primary vendors must hold a fresh, verified, unqualified SOC 2 Type II report and fresh penetration test attestation within 365 days with zero open Critical or High findings. Stale or unverified assurance attestations force immediate fail-closed abstention.
