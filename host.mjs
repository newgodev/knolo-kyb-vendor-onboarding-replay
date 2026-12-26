// Fail-closed Enterprise KYB & Third-Party Vendor Onboarding gate CLI host.
// Verifies Knolo V5 receipt cryptographically via @knolo/cli, checks pin, query,
// spans, and 4/4 normative KYB/TPRM rule completeness, verifies SOC 2 Type II
// and pen-test attestation freshness, and evaluates the vendor dossier
// deterministically. Exits 1 with ABSTAIN on any receipt, pin, query,
// partial-retrieval, expired/unverified attestation, or tamper failure.
// Apache-2.0.
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { cliReceiptVerify } from './src/knolo-harness.mjs';
import { CANONICAL_QUERY, extractRulesFromReceipt } from './src/rules.mjs';
import { evaluateVendorDossier } from './src/solver.mjs';

const ROOT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PINS_PATH = path.join(ROOT_DIR, 'proof', 'pins.json');

function parseArgs(argv) {
  const out = Object.create(null);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--pack' || a === '--receipt' || a === '--dossier' || a === '--expect-edition' || a === '--query') {
      const val = argv[++i];
      if (!val || val.startsWith('--')) throw new Error(`Missing value for ${a}`);
      out[a.slice(2)] = val;
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  if (!out.pack || !out.receipt || !out.dossier) {
    throw new Error('Usage: node host.mjs --pack <file.v5> --receipt <bundle.json> --dossier <dossier.json> [--expect-edition edition-a|edition-b]');
  }
  return out;
}

export async function runHostGate({
  packPath,
  receiptPath,
  dossierPath,
  expectEdition = null,
  expectedQuery = CANONICAL_QUERY,
}) {
  const cliVerify = await cliReceiptVerify(receiptPath, packPath);
  if (!cliVerify.ok || !cliVerify.json || cliVerify.json.ok !== true) {
    return {
      exitCode: 1,
      payload: {
        verdict: 'ABSTAIN',
        reason: 'RECEIPT_VERIFY_FAILED',
        detail: (cliVerify.stderr || cliVerify.stdout || 'knolo receipt verify failed').trim(),
        receiptVerified: false,
      },
    };
  }

  let expectedPin = null;
  if (expectEdition) {
    const pins = JSON.parse(await readFile(PINS_PATH, 'utf8'));
    const entry = pins.editions?.[expectEdition];
    if (!entry) {
      return {
        exitCode: 1,
        payload: { verdict: 'ABSTAIN', reason: 'UNKNOWN_EXPECTED_EDITION', detail: `Unknown edition "${expectEdition}"`, receiptVerified: true },
      };
    }
    expectedPin = { edition: expectEdition, sha256: entry.sha256, stateRoot: entry.stateRoot };
  }

  const [packBytes, bundleText, dossierText] = await Promise.all([
    readFile(packPath),
    readFile(receiptPath, 'utf8'),
    readFile(dossierPath, 'utf8'),
  ]);
  const bundle = JSON.parse(bundleText);
  const dossier = JSON.parse(dossierText);

  const extracted = extractRulesFromReceipt({ bundle, packBytes, expectedPin, expectedQuery });
  if (!extracted.ok) {
    return {
      exitCode: 1,
      payload: {
        verdict: 'ABSTAIN',
        reason: extracted.reason,
        detail: extracted.detail,
        receiptVerified: true,
        receiptId: cliVerify.json.receiptId,
        redactedCaller: cliVerify.json.redactedCaller,
        retrievedRuleIds: extracted.retrievedRuleIds ?? [],
        missingRules: extracted.missingRules ?? [],
        pin: extracted.pin ?? null,
      },
    };
  }

  const evaluation = evaluateVendorDossier(dossier, extracted.rules);
  if (evaluation.verdict === 'ABSTAIN') {
    return {
      exitCode: 1,
      payload: {
        verdict: 'ABSTAIN',
        reason: evaluation.reason,
        detail: evaluation.detail,
        editionId: extracted.editionId,
        receiptVerified: true,
        receiptId: cliVerify.json.receiptId,
        redactedCaller: cliVerify.json.redactedCaller,
        retrievedRuleIds: extracted.retrievedRuleIds,
        pin: extracted.pin,
      },
    };
  }

  return {
    exitCode: 0,
    payload: {
      verdict: evaluation.verdict,
      approved: evaluation.approved,
      editionId: extracted.editionId,
      receiptVerified: true,
      receiptId: cliVerify.json.receiptId,
      redactedCaller: cliVerify.json.redactedCaller,
      pin: extracted.pin,
      retrievedRuleIds: extracted.retrievedRuleIds,
      evaluation,
    },
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  try {
    const args = parseArgs(process.argv.slice(2));
    const result = await runHostGate({
      packPath: path.resolve(args.pack),
      receiptPath: path.resolve(args.receipt),
      dossierPath: path.resolve(args.dossier),
      expectEdition: args['expect-edition'] ?? null,
      expectedQuery: args.query ?? CANONICAL_QUERY,
    });
    console.log(JSON.stringify(result.payload, null, 2));
    process.exit(result.exitCode);
  } catch (error) {
    console.error(JSON.stringify({ verdict: 'ABSTAIN', reason: 'HOST_ERROR', detail: error instanceof Error ? error.message : String(error) }, null, 2));
    process.exit(1);
  }
}
