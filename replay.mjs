// End-to-end deterministic build (--build) and offline clean-room verification
// harness for knolo-kyb-vendor-onboarding-replay.
// Uses @knolo/box@0.1.4, @knolo/mcp@0.2.6 (stdio JSON-RPC), and @knolo/cli@6.2.13.
// Apache-2.0.
import assert from 'node:assert/strict';
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ROOT_DIR,
  StdioMcpClient,
  buildAndExportEdition,
  cliReceiptCite,
  cliReceiptExport,
  cliReceiptVerify,
  runNode,
} from './src/knolo-harness.mjs';
import {
  CANONICAL_QUERY,
  CROSS_QUESTION_QUERY,
  REQUIRED_RULE_IDS,
  parseRuleChunk,
} from './src/rules.mjs';

const PACKS_DIR = path.join(ROOT_DIR, 'packs');
const PROOF_DIR = path.join(ROOT_DIR, 'proof');
const PINS_PATH = path.join(PROOF_DIR, 'pins.json');
const OUTPUT_PATH = path.join(PROOF_DIR, 'output.json');
const HOST_SCRIPT = path.join(ROOT_DIR, 'host.mjs');
const FLAGSHIP_DOSSIER = path.join(ROOT_DIR, 'dossiers', 'flagship-vendor.json');
const EXPIRED_DOSSIER = path.join(ROOT_DIR, 'dossiers', 'expired-assurance-abstain.json');

const EDITION_SPECS = [
  {
    key: 'edition-a',
    editionId: 'kyb-zero-waiver-2026',
    title: 'Edition A -- Strict Regulated KYB 2026 (Zero Waivers)',
    notesDir: path.join(PACKS_DIR, 'edition-a'),
    packFile: 'edition-a.v5',
    policyFile: 'edition-a.policy.json',
    exportReportFile: 'edition-a.export-report.json',
    expectedChunks: 4,
  },
  {
    key: 'edition-b',
    editionId: 'kyb-tiered-waiver-2026',
    title: 'Edition B -- Tiered Enterprise KYB + 90-Day CISO/DPO Bridge Waiver 2026',
    notesDir: path.join(PACKS_DIR, 'edition-b'),
    packFile: 'edition-b.v5',
    policyFile: 'edition-b.policy.json',
    exportReportFile: 'edition-b.export-report.json',
    expectedChunks: 4,
  },
];

const RECEIPT_SPECS = [
  {
    name: 'edition-a',
    editionKey: 'edition-a',
    bundleFile: 'edition-a.receipt.json',
    query: CANONICAL_QUERY,
    limit: 6,
    expectedHitCount: 4,
    expectedRuleIds: [...REQUIRED_RULE_IDS],
    expectedMissingRuleIds: [],
  },
  {
    name: 'edition-b',
    editionKey: 'edition-b',
    bundleFile: 'edition-b.receipt.json',
    query: CANONICAL_QUERY,
    limit: 6,
    expectedHitCount: 4,
    expectedRuleIds: [...REQUIRED_RULE_IDS],
    expectedMissingRuleIds: [],
  },
  {
    name: 'edition-b-partial',
    editionKey: 'edition-b',
    bundleFile: 'edition-b-partial.receipt.json',
    query: CANONICAL_QUERY,
    limit: 2,
    expectedHitCount: 2,
    expectedRuleIds: null,
  },
  {
    name: 'edition-a-kyb-only',
    editionKey: 'edition-a',
    bundleFile: 'edition-a-kyb-only.receipt.json',
    query: CROSS_QUESTION_QUERY,
    limit: 2,
    expectedHitCount: 1,
    expectedRuleIds: ['kyb-sanctions-ubo'],
  },
];

async function runMultiEditionMcpSession(editionMounts, auditDir, workDir) {
  await mkdir(auditDir, { recursive: true });
  const mcpConfigPath = path.join(workDir, 'knolo-mcp.json');
  const mcpConfig = {
    agentId: 'kyb-vendor-verifier',
    sessionId: 'knolo-kyb-vendor-onboarding-session',
    auditDir,
    mounts: editionMounts.map((m) => ({
      id: m.key,
      path: m.packPath,
      sha256: m.sha256,
      stateRoot: m.stateRoot,
      policyPath: m.policyPath,
      agents: ['kyb-vendor-verifier'],
      principal: 'box:reader',
    })),
  };
  await writeFile(mcpConfigPath, `${JSON.stringify(mcpConfig, null, 2)}\n`, 'utf8');

  const client = new StdioMcpClient(mcpConfigPath);
  const captured = [];
  try {
    const init = await client.request('initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'knolo-kyb-vendor-onboarding-replay', version: '1.0.0' },
    });
    assert.ok(init?.serverInfo?.name);
    client.notify('notifications/initialized', {});

    const toolList = await client.request('tools/list', {});
    const toolNames = new Set((toolList?.tools ?? []).map((t) => t.name));
    for (const required of ['knolo_search', 'knolo_get', 'knolo_verify', 'knolo_status']) {
      assert.ok(toolNames.has(required));
    }

    const status = await client.callTool('knolo_status', {});
    assert.equal(status.mounts.length, editionMounts.length);
    for (const m of editionMounts) {
      const verifyRes = await client.callTool('knolo_verify', { imageId: m.key });
      assert.equal(verifyRes.results[0].valid, true);
      assert.equal(verifyRes.results[0].byteSha256, m.sha256);
      assert.equal(verifyRes.results[0].stateRoot, m.stateRoot);
    }

    for (const spec of RECEIPT_SPECS) {
      const mount = editionMounts.find((m) => m.key === spec.editionKey);
      const search = await client.callTool('knolo_search', {
        query: spec.query,
        imageIds: [spec.editionKey],
        limit: spec.limit,
      });
      assert.equal(search.hits.length, spec.expectedHitCount, `${spec.name}: hit count mismatch (got ${search.hits.length})`);
      const receiptIds = new Set(search.hits.map((h) => h.receiptId));
      assert.equal(receiptIds.size, 1);
      const receiptId = search.hits[0].receiptId;
      assert.match(receiptId, /^qr_[a-f0-9]{24}$/);

      const fetchedRuleIds = [];
      for (const hit of search.hits) {
        assert.equal(hit.imageId, spec.editionKey);
        assert.equal(hit.stateRoot, mount.stateRoot);
        assert.equal(hit.match, 'all');
        const fetched = await client.callTool('knolo_get', {
          imageId: hit.imageId,
          objectId: hit.objectId,
          stateRoot: hit.stateRoot,
        });
        const parsed = parseRuleChunk(fetched.content);
        assert.equal(parsed.editionId, mount.editionId);
        fetchedRuleIds.push(parsed.ruleId);
      }
      fetchedRuleIds.sort();
      if (spec.expectedRuleIds !== null) {
        assert.deepEqual(fetchedRuleIds, spec.expectedRuleIds, `${spec.name}: rule IDs mismatch`);
      }
      const missingRuleIds = REQUIRED_RULE_IDS.filter((r) => !fetchedRuleIds.includes(r));
      captured.push({ spec, receiptId, fetchedRuleIds, missingRuleIds, objectIds: search.hits.map((h) => h.objectId) });
    }
  } finally {
    await client.close();
  }
  return { mcpConfigPath, captured };
}

function sanitizeExportReport(report, editionKey) {
  return {
    ok: report.ok,
    license: report.license,
    findings: report.findings,
    overrides: report.overrides,
    images: report.images.map((img) => ({
      scope: img.scope,
      file: `proof/${editionKey}.v5`,
      sha256: img.sha256,
      stateRoot: img.stateRoot,
      bytes: img.bytes,
    })),
  };
}

async function runHostCli(args) {
  const res = await runNode(HOST_SCRIPT, args);
  let json = null;
  try { json = JSON.parse(res.stdout || res.stderr); } catch { json = null; }
  return { ...res, json };
}

export async function runBuild() {
  const workDir = await mkdtemp(path.join(os.tmpdir(), 'knolo-kyb-build-'));
  try {
    await mkdir(PROOF_DIR, { recursive: true });
    for (const spec of RECEIPT_SPECS) await rm(path.join(PROOF_DIR, spec.bundleFile), { force: true });

    const builtEditions = [];
    const pinsManifest = {
      canonicalQuery: CANONICAL_QUERY,
      crossQuestionQuery: CROSS_QUESTION_QUERY,
      license: 'Apache-2.0',
      allowPrivateUsed: false,
      editions: {},
    };

    for (const ed of EDITION_SPECS) {
      const built = await buildAndExportEdition({
        notesDir: ed.notesDir,
        editionKey: ed.key,
        expectedChunkCount: ed.expectedChunks,
        workDir,
      });
      const packPath = path.join(PROOF_DIR, ed.packFile);
      const policyPath = path.join(PROOF_DIR, ed.policyFile);
      const reportPath = path.join(PROOF_DIR, ed.exportReportFile);
      await copyFile(built.exportedPackPath, packPath);
      await writeFile(policyPath, built.policyJson.replace(/\r\n/g, '\n'), 'utf8');
      await writeFile(reportPath, `${JSON.stringify(sanitizeExportReport(built.exportReport, ed.key), null, 2)}\n`, 'utf8');

      pinsManifest.editions[ed.key] = {
        editionId: ed.editionId,
        title: ed.title,
        pack: `proof/${ed.packFile}`,
        policy: `proof/${ed.policyFile}`,
        exportReport: `proof/${ed.exportReportFile}`,
        license: 'Apache-2.0',
        sha256: built.sha256,
        stateRoot: built.stateRoot,
        bytes: built.bytes.length,
        chunks: built.chunks,
        findings: [],
        overrides: [],
      };
      builtEditions.push({ ...ed, packPath, policyPath, sha256: built.sha256, stateRoot: built.stateRoot, bytes: built.bytes });
    }

    assert.notEqual(pinsManifest.editions['edition-a'].sha256, pinsManifest.editions['edition-b'].sha256);
    assert.notEqual(pinsManifest.editions['edition-a'].stateRoot, pinsManifest.editions['edition-b'].stateRoot);

    const auditDir = path.join(workDir, 'audit');
    const { mcpConfigPath, captured } = await runMultiEditionMcpSession(builtEditions, auditDir, workDir);

    const outputReceipts = {};
    for (const item of captured) {
      const ed = builtEditions.find((e) => e.key === item.spec.editionKey);
      const bundlePath = path.join(PROOF_DIR, item.spec.bundleFile);
      const exportRes = await cliReceiptExport({ receiptId: item.receiptId, mcpConfigPath, outPath: bundlePath, redact: true });
      assert.equal(exportRes.ok, true, `export failed for ${item.spec.name}`);

      const rawReceipt = await readFile(bundlePath, 'utf8');
      if (rawReceipt.includes('\r')) {
        await writeFile(bundlePath, rawReceipt.replace(/\r\n/g, '\n'), 'utf8');
      }

      const verifyRes = await cliReceiptVerify(bundlePath, ed.packPath);
      assert.equal(verifyRes.ok, true);
      assert.equal(verifyRes.json.ok, true);
      assert.equal(verifyRes.json.redactedCaller, true);
      assert.equal(verifyRes.json.byteSha256, ed.sha256);
      assert.equal(verifyRes.json.stateRoot, ed.stateRoot);

      const citeRes = await cliReceiptCite(bundlePath, ed.packPath);
      assert.equal(citeRes.ok, true);
      assert.equal(citeRes.json.version, 'knolo-verified-answer-v1');

      outputReceipts[item.spec.name] = {
        editionKey: item.spec.editionKey,
        bundleFile: `proof/${item.spec.bundleFile}`,
        packFile: `proof/${ed.packFile}`,
        query: item.spec.query,
        limit: item.spec.limit,
        retrievedRuleIds: item.fetchedRuleIds,
        missingRuleIds: item.missingRuleIds,
        verify: verifyRes.json,
        cite: citeRes.json,
      };
    }

    await writeFile(PINS_PATH, `${JSON.stringify(pinsManifest, null, 2)}\n`, 'utf8');
    await writeFile(OUTPUT_PATH, `${JSON.stringify({ pins: pinsManifest, receipts: outputReceipts }, null, 2)}\n`, 'utf8');

    console.log('Built and verified both Knolo V5 Enterprise KYB editions and 4 redacted receipts:');
    for (const ed of EDITION_SPECS) {
      const p = pinsManifest.editions[ed.key];
      console.log(`  [${ed.key}] sha256=${p.sha256} stateRoot=${p.stateRoot} (${p.chunks} chunks, ${p.bytes} bytes)`);
    }
    console.log('  [edition-b-partial] missingRuleIds =', outputReceipts['edition-b-partial'].missingRuleIds.join(', '));
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
}

export async function runVerify() {
  const workDir = await mkdtemp(path.join(os.tmpdir(), 'knolo-kyb-verify-'));
  try {
    const committedPins = JSON.parse(await readFile(PINS_PATH, 'utf8'));
    const committedOutput = JSON.parse(await readFile(OUTPUT_PATH, 'utf8'));
    assert.deepEqual(committedOutput.pins, committedPins);

    const editionMounts = [];
    for (const ed of EDITION_SPECS) {
      const packPath = path.join(PROOF_DIR, ed.packFile);
      const policyPath = path.join(PROOF_DIR, ed.policyFile);
      const committedBytes = await readFile(packPath);
      const committedPolicy = await readFile(policyPath, 'utf8');
      const committedPin = committedPins.editions[ed.key];

      const rebuilt = await buildAndExportEdition({
        notesDir: ed.notesDir,
        editionKey: ed.key,
        expectedChunkCount: ed.expectedChunks,
        workDir,
      });
      assert.equal(Buffer.compare(rebuilt.bytes, committedBytes), 0, `${ed.key}: rebuilt .v5 differs byte-for-byte`);
      assert.equal(rebuilt.sha256, committedPin.sha256);
      assert.equal(rebuilt.stateRoot, committedPin.stateRoot);
      assert.equal(committedPolicy, rebuilt.policyJson.replace(/\r\n/g, '\n'));

      editionMounts.push({ ...ed, packPath, policyPath, sha256: rebuilt.sha256, stateRoot: rebuilt.stateRoot, bytes: committedBytes });
    }

    const auditDir = path.join(workDir, 'audit');
    const { mcpConfigPath, captured } = await runMultiEditionMcpSession(editionMounts, auditDir, workDir);
    assert.equal(captured.length, RECEIPT_SPECS.length);

    for (const item of captured) {
      const ed = editionMounts.find((e) => e.key === item.spec.editionKey);
      const freshBundle = path.join(workDir, `fresh-${item.spec.bundleFile}`);
      assert.equal((await cliReceiptExport({ receiptId: item.receiptId, mcpConfigPath, outPath: freshBundle, redact: true })).ok, true);
      const fv = await cliReceiptVerify(freshBundle, ed.packPath);
      assert.equal(fv.ok, true);
      assert.equal(fv.json.ok, true);
      const fc = await cliReceiptCite(freshBundle, ed.packPath);
      assert.equal(fc.ok, true);
      assert.equal(fc.json.version, 'knolo-verified-answer-v1');
    }

    for (const spec of RECEIPT_SPECS) {
      const ed = editionMounts.find((e) => e.key === spec.editionKey);
      const bundlePath = path.join(PROOF_DIR, spec.bundleFile);
      const committedRec = committedOutput.receipts[spec.name];
      const ver = await cliReceiptVerify(bundlePath, ed.packPath);
      assert.equal(ver.ok, true);
      assert.deepEqual(ver.json, committedRec.verify);
      const cite = await cliReceiptCite(bundlePath, ed.packPath);
      assert.equal(cite.ok, true);
      assert.deepEqual(cite.json, committedRec.cite);
    }

    const edAPack = path.join(PROOF_DIR, 'edition-a.v5');
    const edBPack = path.join(PROOF_DIR, 'edition-b.v5');
    const edARec = path.join(PROOF_DIR, 'edition-a.receipt.json');
    const edBRec = path.join(PROOF_DIR, 'edition-b.receipt.json');
    const edBPartialRec = path.join(PROOF_DIR, 'edition-b-partial.receipt.json');
    const edAKybRec = path.join(PROOF_DIR, 'edition-a-kyb-only.receipt.json');

    const hostA = await runHostCli(['--pack', edAPack, '--receipt', edARec, '--dossier', FLAGSHIP_DOSSIER, '--expect-edition', 'edition-a']);
    assert.equal(hostA.code, 0);
    assert.equal(hostA.json.verdict, 'DENY_SUBPROCESSOR_CHAIN');
    assert.equal(hostA.json.approved, false);

    const hostB = await runHostCli(['--pack', edBPack, '--receipt', edBRec, '--dossier', FLAGSHIP_DOSSIER, '--expect-edition', 'edition-b']);
    assert.equal(hostB.code, 0);
    assert.equal(hostB.json.verdict, 'APPROVE_WITH_WAIVER');
    assert.equal(hostB.json.approved, true);
    assert.deepEqual(hostB.json.evaluation.appliedWaiverIds, ['WAIVER-TPRM-2026-19']);

    const hostPartial = await runHostCli(['--pack', edBPack, '--receipt', edBPartialRec, '--dossier', FLAGSHIP_DOSSIER, '--expect-edition', 'edition-b']);
    assert.equal(hostPartial.code, 1);
    assert.equal(hostPartial.json.receiptVerified, true);
    assert.equal(hostPartial.json.verdict, 'ABSTAIN');
    assert.equal(hostPartial.json.reason, 'MISSING_REQUIRED_RULE');
    assert.equal(hostPartial.json.missingRules.length, 2);

    const hostExpired = await runHostCli(['--pack', edBPack, '--receipt', edBRec, '--dossier', EXPIRED_DOSSIER, '--expect-edition', 'edition-b']);
    assert.equal(hostExpired.code, 1);
    assert.equal(hostExpired.json.receiptVerified, true);
    assert.equal(hostExpired.json.verdict, 'ABSTAIN');
    assert.equal(hostExpired.json.reason, 'EXPIRED_OR_UNVERIFIED_ATTESTATION');

    assert.equal((await cliReceiptVerify(edARec, edBPack)).ok, false);
    assert.equal((await cliReceiptVerify(edBRec, edAPack)).ok, false);
    const hostSwap = await runHostCli(['--pack', edAPack, '--receipt', edARec, '--dossier', FLAGSHIP_DOSSIER, '--expect-edition', 'edition-b']);
    assert.equal(hostSwap.code, 1);
    assert.equal(hostSwap.json.verdict, 'ABSTAIN');
    assert.equal(hostSwap.json.reason, 'PIN_EDITION_MISMATCH');

    const hostCrossQ = await runHostCli(['--pack', edAPack, '--receipt', edAKybRec, '--dossier', FLAGSHIP_DOSSIER, '--expect-edition', 'edition-a']);
    assert.equal(hostCrossQ.code, 1);
    assert.equal(hostCrossQ.json.receiptVerified, true);
    assert.equal(hostCrossQ.json.verdict, 'ABSTAIN');
    assert.equal(hostCrossQ.json.reason, 'QUERY_MISMATCH');

    for (const ed of editionMounts) {
      const tampered = Buffer.from(ed.bytes);
      tampered[Math.floor(tampered.length / 2)] ^= 0x01;
      const tPath = path.join(workDir, `tampered-${ed.packFile}`);
      await writeFile(tPath, tampered);
      const recPath = ed.key === 'edition-a' ? edARec : edBRec;
      assert.equal((await cliReceiptVerify(recPath, tPath)).ok, false);
      assert.equal((await cliReceiptCite(recPath, tPath)).ok, false);
      const th = await runHostCli(['--pack', tPath, '--receipt', recPath, '--dossier', FLAGSHIP_DOSSIER]);
      assert.equal(th.code, 1);
      assert.equal(th.json.reason, 'RECEIPT_VERIFY_FAILED');
    }

    const rawRoot = JSON.parse(await readFile(edARec, 'utf8'));
    const orig = rawRoot.receipt.queryResult.resultRoot;
    rawRoot.receipt.queryResult.resultRoot = orig.slice(0, -1) + (orig.endsWith('0') ? '1' : '0');
    const tRootPath = path.join(workDir, 'tampered-root.receipt.json');
    await writeFile(tRootPath, `${JSON.stringify(rawRoot, null, 2)}\n`, 'utf8');
    assert.equal((await cliReceiptVerify(tRootPath, edAPack)).ok, false);
    assert.equal((await cliReceiptCite(tRootPath, edAPack)).ok, false);

    const rawOob = JSON.parse(await readFile(edARec, 'utf8'));
    rawOob.receipt.returned[0].end += 1;
    const tOobPath = path.join(workDir, 'tampered-oob.receipt.json');
    await writeFile(tOobPath, `${JSON.stringify(rawOob, null, 2)}\n`, 'utf8');
    assert.equal((await cliReceiptVerify(tOobPath, edAPack)).ok, false);
    assert.equal((await cliReceiptCite(tOobPath, edAPack)).ok, false);

    const rawTrunc = JSON.parse(await readFile(edARec, 'utf8'));
    rawTrunc.receipt.returned[0].end -= 1;
    const tTruncPath = path.join(workDir, 'tampered-trunc.receipt.json');
    await writeFile(tTruncPath, `${JSON.stringify(rawTrunc, null, 2)}\n`, 'utf8');
    const thTrunc = await runHostCli(['--pack', edAPack, '--receipt', tTruncPath, '--dossier', FLAGSHIP_DOSSIER]);
    assert.equal(thTrunc.code, 1);
    assert.equal(thTrunc.json.reason, 'TRUNCATED_OBJECT_SPAN');

    console.log(
      'Verified 2/2 byte-identical V5 editions, 4/4 redacted receipts (verify + cite), ' +
      'dual-edition opposite verdicts (DENY_SUBPROCESSOR_CHAIN vs APPROVE_WITH_WAIVER), ' +
      'valid-receipt ABSTAIN (partial retrieval + expired SOC2/pen-test attestation), ' +
      'cross-edition pin-swap, cross-question replay, and 1-byte tamper fail-closed proofs.'
    );
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  if (process.argv.includes('--build')) await runBuild();
  else await runVerify();
}
