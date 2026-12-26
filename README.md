# Knolo Enterprise KYB & Vendor Security Onboarding Policy Replay

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

> **Offline Interactive Forensic Viewer:** Open [`index.html`](index.html) locally in any browser (`file://`-ready, strict CSP `default-src 'none'`, zero external requests). Pure-JS SHA-256 + canonical CBOR live-mounts and cryptographically verifies both embedded `.v5` images directly in the browser -- validating `byteSha256`, `KNLOV5` superblocks (`knolo:superblock:v1`), all 3 `KSEG` segment digests (`knolo:segment:v1`), `COMMIT -> OBJECT/EVENT` digests, per-object/event identities + `objectRoot`/`eventRoot`, live `commitDigest -> stateRoot` derivation, live chunk extraction, and raw receipt `bundleSha256` alongside the interactive 8-scenario switcher and Vendor Subprocessor Chain sandbox.

**Can a Tier-1 enterprise SaaS vendor and its subprocessor chain be onboarded to process regulated customer PII without UBO sanctions exposure, cross-border residency violations, or an active CISO+DPO compensating-control waiver?**

In `dossiers/flagship-vendor.json` (`VND-2026-0418`, `Helios Telemetry Cloud GmbH`), the primary vendor satisfies every Enterprise KYB, UBO (`100%` disclosed), sanctions (`0` hits), corporate standing (`ACTIVE`), unqualified SOC 2 Type II (`90d <= 365d`), penetration test (`120d <= 365d`, `0` Critical/High CVEs), and dedicated KMS requirement. Its first subprocessor (`sub-eu-vault`, `DE`) is fully compliant, while its second subprocessor (`sub-us-analytics`, `US`, `SCC_2021`, signed DPA) holds `ISO_27001` (rather than `SOC2_TYPE_II`) and uses shared KMS (`usesDedicatedKmsKey: false`) on `CONFIDENTIAL_PII`, accompanied by a dual-signed (`CISO + DPO`), vendor+subprocessor+control-scoped, unexpired `90`-day risk waiver (`WAIVER-TPRM-2026-19`).

Running the **exact same MCP query** (`enterprise kyb vendor security subprocessor onboarding policy rule`) over local stdio `@knolo/mcp@0.2.6` against two pinned Apache-2.0 Knolo V5 policy editions yields **opposite, formally verified onboarding verdicts**:

- **Edition A (`kyb-zero-waiver-2026`, `proof/edition-a.v5`)**: Zero risk waivers permitted. `sub-us-analytics` violates subprocessor SOC 2 Type II parity on `CONFIDENTIAL_PII` and dedicated KMS isolation -> **`DENY_SUBPROCESSOR_CHAIN`** (`2` blocking findings; precedence: `DENY_SANCTIONS_KYB > DENY_DATA_RESIDENCY > DENY_SECURITY_ASSURANCE > DENY_SUBPROCESSOR_CHAIN > DENY_KMS_ENCRYPTION > APPROVE_WITH_WAIVER > APPROVE`).
- **Edition B (`kyb-tiered-waiver-2026`, `proof/edition-b.v5`)**: Permits tightly scoped, dual-signed (`CISO + DPO`), unexpired `<= 90`-day subprocessor bridge waivers (`SUBPROCESSOR_ISO27001_BRIDGE` on `CONFIDENTIAL_PII` only, `SUBPROCESSOR_SHARED_KMS_BRIDGE` outside `RESTRICTED_REGULATED`) while keeping sanctions, prohibited jurisdictions (`KP,IR,SY,CU,RU,BY`), incomplete UBOs, unsigned DPAs, unapproved cross-border transfers, qualified SOC 2 opinions, open Critical/High CVEs, `NONE`-certified subprocessors, undeclared fourth parties, and `RESTRICTED_REGULATED` shared KMS strictly non-waivable -> **`APPROVE_WITH_WAIVER`** (`WAIVER-TPRM-2026-19`).

And **a valid receipt is not enough**:

- **Valid-Receipt Abstention on Partial Retrieval (`proof/edition-b-partial.receipt.json`, `limit: 2` on `edition-b.v5`)**: `knolo receipt verify` returns **`ok: true`** (`redactedCaller: true`) and `knolo receipt cite` returns `knolo-verified-answer-v1`, yet the 2 returned chunks omit `security-assurance, waivers-and-verdicts`. The fail-closed host exits **`1`** with **`ABSTAIN` (`MISSING_REQUIRED_RULE`)**.
- **Valid-Receipt Abstention on Expired SOC 2 / Pen-Test Attestation (`dossiers/expired-assurance-abstain.json`)**: Even with a 100% cryptographically verified, complete `4/4`-rule Edition B receipt (`knolo receipt verify -> ok: true`), a SOC 2 Type II attestation aged `366d` (`31,622,400s > MAX_SOC2_ATTESTATION_AGE_DAYS = 365d`) or expired/unverified penetration test forces exit **`1`** with **`ABSTAIN` (`EXPIRED_OR_UNVERIFIED_ATTESTATION`)**.
- **Cross-Edition Pin-Swap & Cross-Question Replay Rejection**: Swapping Edition A's verified receipt into Edition B's pinned slot fails closed (`ABSTAIN / PIN_EDITION_MISMATCH`), and replaying a valid KYB-only query receipt (`proof/edition-a-kyb-only.receipt.json`) fails closed (`ABSTAIN / QUERY_MISMATCH`).
- **Anti-Tamper Proofs**: 1-bit `.v5` pack flips, 1-char `resultRoot` edits, and out-of-bounds span edits (`end += 1`) fail closed in `knolo receipt verify` and `knolo receipt cite`; in-bounds truncated spans (`end -= 1`) fail closed in `host.mjs` (`ABSTAIN / TRUNCATED_OBJECT_SPAN`).

> **A receipt is an integrity check; it does not mean a claim is proven.** A verified receipt proves which exact chunks were retrieved from a pinned Knowledge Image under its declared policy -- not that retrieval covered every normative onboarding rule or that vendor SOC 2 Type II and penetration-test attestations are fresh and verified.

## Reproduce Offline Locally (Node 20 or Node 22+)

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run demo
npm test
npm run verify
```

### Direct Host Gate CLI Checks (Exit 0 vs Fail-Closed Exit 1)

```sh
# Exit 0 -- Edition A (DENY_SUBPROCESSOR_CHAIN, 2 blocking findings, 0 waivers)
node host.mjs --expect-edition edition-a --pack proof/edition-a.v5 --receipt proof/edition-a.receipt.json --dossier dossiers/flagship-vendor.json

# Exit 0 -- Edition B (APPROVE_WITH_WAIVER, WAIVER-TPRM-2026-19)
node host.mjs --expect-edition edition-b --pack proof/edition-b.v5 --receipt proof/edition-b.receipt.json --dossier dossiers/flagship-vendor.json

# Exit 1 -- Valid partial receipt (receiptVerified=true, ABSTAIN: MISSING_REQUIRED_RULE)
node host.mjs --expect-edition edition-b --pack proof/edition-b.v5 --receipt proof/edition-b-partial.receipt.json --dossier dossiers/flagship-vendor.json

# Exit 1 -- Valid 4/4 receipt + expired SOC 2 attestation > 365d (receiptVerified=true, ABSTAIN: EXPIRED_OR_UNVERIFIED_ATTESTATION)
node host.mjs --expect-edition edition-b --pack proof/edition-b.v5 --receipt proof/edition-b.receipt.json --dossier dossiers/expired-assurance-abstain.json

# Exit 1 -- Cross-edition pin swap (receiptVerified=true, ABSTAIN: PIN_EDITION_MISMATCH)
node host.mjs --expect-edition edition-b --pack proof/edition-a.v5 --receipt proof/edition-a.receipt.json --dossier dossiers/flagship-vendor.json

# Exit 1 -- Cross-question receipt replay (receiptVerified=true, ABSTAIN: QUERY_MISMATCH)
node host.mjs --expect-edition edition-a --pack proof/edition-a.v5 --receipt proof/edition-a-kyb-only.receipt.json --dossier dossiers/flagship-vendor.json
```

## Pinned Knowledge Images (`Apache-2.0`)

Both `.v5` Knowledge Images are built deterministically with `@knolo/box@0.1.4` (`knolo-box build`, `knolo-box verify --strict`, `knolo-box export --license Apache-2.0`, `findings: []`, `overrides: []`, `scopes: ["files"]`, never passing `--allow-private`) and pass `@knolo/core@6.2.7` `checkKnowledgePublishV5(..., { license: 'Apache-2.0', allowPrivate: false })` with zero findings. `npm run verify` rebuilds both images cleanly and verifies byte-for-byte equality (`Buffer.compare === 0`).

| Edition | Image | Chunks | Bytes | `sha256` | `stateRoot` |
| --- | --- | ---: | ---: | --- | --- |
| `edition-a` (`kyb-zero-waiver-2026`) | `proof/edition-a.v5` | 4 | 8427 | `2fba49e1af0e3ef186df7c26877e79aa2594ab1080ab50ea11d8826515fad0cb` | `sha256-820b5a0f48f438fb3b38939009a1ef38e0b85dea393f709752ff9cafa3cd3e37` |
| `edition-b` (`kyb-tiered-waiver-2026`) | `proof/edition-b.v5` | 4 | 8506 | `106fcad8e2cdd77d48147d36d472bbbe788b383bfd6c7db47cd6bb62753e6c2e` | `sha256-b4e7753e33bd03ead0c046e803926f284e5ee77ec1481501cf24483ce566f69a` |

## Independent Exhaustive Formal Oracle (`62,208` Onboarding States / `124,416` Checks)

The production onboarding solver (`src/solver.mjs`) is cross-checked against a completely independent brute-force formal oracle (`src/oracle.mjs`, zero shared code) across **`62,208` combinatorial KYB vendor & subprocessor onboarding states (`124,416` dual-edition evaluations)** with **`0` mismatches**:

- **Suite A (`23,040` states / `46,080` checks)**: Subprocessor assurance certification (`SOC2_TYPE_II`, `ISO_27001`, `NONE`), KMS isolation, data-tier ceilings (`STANDARD`, `CONFIDENTIAL_PII`, `RESTRICTED_REGULATED`), depth limits, undeclared fourth parties, DPA/transfer gates, and 10-way dual-signed CISO+DPO waiver scope/expiry/duration (`<= 90d`) matrix.
- **Suite B (`34,560` states / `69,120` checks)**: Corporate registry standing (`ACTIVE`/`SUSPENDED`), UBO coverage thresholds (`100%` vs `75%`), primary & subprocessor sanctions/PEP screening, prohibited jurisdictions (`KP,IR,SY,CU,RU,BY`), primary SOC 2 opinion (`UNQUALIFIED`/`QUALIFIED`), open Critical CVEs, encryption at rest, and cross-border transfer mechanisms.
- **Suite C (`4,608` states / `9,216` checks)**: Exact SOC 2 Type II and penetration-test attestation expiry boundaries (`365d` vs `365d + 1s`, `verified: false`), exact waiver expiry (`t-1/t/t+1`), waiver duration ceiling (`90d` vs `90d + 1s`), and 8-tier precedence invariants.

## Recorded Verification Outputs (`@knolo/cli@6.2.13`, `@knolo/mcp@0.2.6`)

Full outputs for all four redacted receipt bundles are archived in [`proof/output.json`](proof/output.json).

### Edition A (`proof/edition-a.receipt.json` against `proof/edition-a.v5`)

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt verify proof/edition-a.receipt.json --pack proof/edition-a.v5
```

```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_f63197d2b8624a78b99901d5",
  "byteSha256": "2fba49e1af0e3ef186df7c26877e79aa2594ab1080ab50ea11d8826515fad0cb",
  "stateRoot": "sha256-820b5a0f48f438fb3b38939009a1ef38e0b85dea393f709752ff9cafa3cd3e37",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt cite proof/edition-a.receipt.json --pack proof/edition-a.v5
```

```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-0ecad9ce0ac0b57350519cdf215ace92280145565676f75257e425459473de96",
  "pack": {
    "byteSha256": "2fba49e1af0e3ef186df7c26877e79aa2594ab1080ab50ea11d8826515fad0cb",
    "stateRoot": "sha256-820b5a0f48f438fb3b38939009a1ef38e0b85dea393f709752ff9cafa3cd3e37"
  }
}
```

### Edition B (`proof/edition-b.receipt.json` against `proof/edition-b.v5`)

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt verify proof/edition-b.receipt.json --pack proof/edition-b.v5
```

```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_cd7b87380e4b4bacbcc2d785",
  "byteSha256": "106fcad8e2cdd77d48147d36d472bbbe788b383bfd6c7db47cd6bb62753e6c2e",
  "stateRoot": "sha256-b4e7753e33bd03ead0c046e803926f284e5ee77ec1481501cf24483ce566f69a",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt cite proof/edition-b.receipt.json --pack proof/edition-b.v5
```

```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-4674ba016ae8e81f63d89aab4275979b8e3af86f87ed1cd430318d3b7c7e5fdc",
  "pack": {
    "byteSha256": "106fcad8e2cdd77d48147d36d472bbbe788b383bfd6c7db47cd6bb62753e6c2e",
    "stateRoot": "sha256-b4e7753e33bd03ead0c046e803926f284e5ee77ec1481501cf24483ce566f69a"
  }
}
```

### Valid-Receipt Abstention (`proof/edition-b-partial.receipt.json`, `limit: 2` on `proof/edition-b.v5`)

```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_afe05861f6c84dc18db233ff",
  "byteSha256": "106fcad8e2cdd77d48147d36d472bbbe788b383bfd6c7db47cd6bb62753e6c2e",
  "stateRoot": "sha256-b4e7753e33bd03ead0c046e803926f284e5ee77ec1481501cf24483ce566f69a",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-2b3ed63671110d118a4b0f2ae56124a3fc98a65e62a04b971299e9c72bb0e94f",
  "pack": {
    "byteSha256": "106fcad8e2cdd77d48147d36d472bbbe788b383bfd6c7db47cd6bb62753e6c2e",
    "stateRoot": "sha256-b4e7753e33bd03ead0c046e803926f284e5ee77ec1481501cf24483ce566f69a"
  }
}
```

Even though `knolo receipt verify` returns `ok: true`, `host.mjs` exits `1` with `ABSTAIN (MISSING_REQUIRED_RULE)` because `security-assurance, waivers-and-verdicts` were omitted. Likewise, presenting the valid `4/4` Edition B receipt (`qr_cd7b87380e4b4bacbcc2d785`) against `dossiers/expired-assurance-abstain.json` exits `1` with `ABSTAIN (EXPIRED_OR_UNVERIFIED_ATTESTATION)`.

## License and Disclosure

Licensed under the [Apache License, Version 2.0](LICENSE).

An automated coding agent produced and tested this pack. I am the entrant and stand behind the submission. I confirm I have the right to contribute it under Apache-2.0.
