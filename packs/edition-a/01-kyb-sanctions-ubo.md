# Edition A -- KYB Corporate Registry, UBO & Sanctions Screening (kyb-zero-waiver-2026)

Enterprise kyb vendor security subprocessor onboarding policy rule enforcing ubo beneficial ownership sanctions jurisdiction screening.
Every enterprise kyb vendor security subprocessor onboarding policy rule evaluation forbids sanctioned entities, prohibited jurisdictions, inactive corporate registry standing, incomplete beneficial ownership coverage, and unresolved adverse PEP matches across primary vendors and subprocessors.

RULE_ID: kyb-sanctions-ubo
EDITION_ID: kyb-zero-waiver-2026
FORBID_SANCTIONED_ENTITY: true
FORBID_PROHIBITED_JURISDICTIONS: true
PROHIBITED_JURISDICTIONS: KP,IR,SY,CU,RU,BY
REQUIRE_ACTIVE_REGISTRY_STANDING: true
REQUIRE_UBO_DISCLOSURE: true
MIN_UBO_COVERAGE_PCT: 100
UBO_THRESHOLD_PCT: 25
FORBID_UNRESOLVED_ADVERSE_PEP: true

Sanctions, prohibited jurisdictions, and beneficial ownership failures are strictly non-waivable under every edition. Evaluating only ubo beneficial ownership sanctions jurisdiction screening is never sufficient to approve onboarding without verifying security assurance, subprocessor residency, and waiver rules.
