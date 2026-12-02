#!/usr/bin/env bun
// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Zero-Dependency Portable Cross-Language Air-Gapped Offline Attestation Verifier CLI Facade (10.154).
 *
 * Delegates implementation cleanly to cohesive submodules under `t/harness/offline-verifier/`:
 *   - `offline-verifier/canonical.ts`: Pure canonical framing, DSSE v1 PAE & Role-SoD predicates
 *   - `offline-verifier/crypto.ts`: SHA-256, POSIX lstat containment, Ed25519 & Trust Store
 *   - `offline-verifier/policy.ts`: Audit policy manifests, DSSE v1 signed policies & monotonic merge
 *   - `offline-verifier/verify.ts`: Report, Fleet, Cache, Bundle, in-toto & DSSE v1 verification
 *   - `offline-verifier/governance-guard.ts`: AI Governance Core Self-Modification Guard
 */

import {codePointCompare} from './offline-verifier/canonical.ts';
import {exportTrustBundleOffline, loadTrustStoreJsonLite, type TrustPair} from './offline-verifier/crypto.ts';
import {
  assertPolicyFreshnessAndVersion,
  loadAuditPolicyJson,
  loadSignedAuditPolicyJson,
  mergeAuditPolicyStrict,
  signAuditPolicyOffline,
  type AuditPolicyManifest,
  type FleetVerifyOptions,
  type VerifiedSignedAuditPolicy,
} from './offline-verifier/policy.ts';
import {
  cosignDsseStatementOffline,
  emitIntotoVerificationStatement,
  inspectDsseStatementVerified,
  inspectFleetBundleVerified,
  packFleetBundleOffline,
  verifyCacheOffline,
  verifyFleetOffline,
  verifyReportOffline,
} from './offline-verifier/verify.ts';
import {evaluateGovernanceCoreDiff} from './offline-verifier/governance-guard.ts';

export * from './offline-verifier/canonical.ts';
export * from './offline-verifier/crypto.ts';
export * from './offline-verifier/policy.ts';
export * from './offline-verifier/verify.ts';
export * from './offline-verifier/governance-guard.ts';

const VERIFY_RESULT_SCHEMA = 'de.attestation.offline-verify-result.v1';

function emitJsonResult(
  ok: boolean,
  mode: string,
  targetPath: string,
  storePath: string,
  detailOrReason: string,
  extra: Record<string, unknown> = {},
): void {
  const doc: Record<string, unknown> = {
    schema: VERIFY_RESULT_SCHEMA,
    ok,
    mode,
    target: targetPath,
    trustStore: storePath,
    [ok ? 'detail' : 'reason']: detailOrReason,
    ...extra,
  };
  process.stdout.write(`${JSON.stringify(doc)}\n`);
}

function parseExportArgs(rest: string[]): {
  pubPaths: string[];
  revokedIds: string[];
  roleBindings: Array<[string, string]>;
} {
  const pubPaths: string[] = [];
  const revokedIds: string[] = [];
  const roleBindings: Array<[string, string]> = [];
  for (let i = 0; i < rest.length; i += 1) {
    if (rest[i] === '--revoke') {
      if (i + 1 >= rest.length) throw new Error('--revoke requires a keyId argument');
      revokedIds.push(rest[i + 1]);
      i += 1;
    } else if (rest[i] === '--role') {
      if (i + 1 >= rest.length) throw new Error('--role requires a <keyId>=<role> argument');
      const raw = rest[i + 1];
      const eq = raw.indexOf('=');
      if (eq <= 0 || eq >= raw.length - 1) {
        throw new Error(`--role requires <keyId>=<role> format, got: ${raw}`);
      }
      roleBindings.push([raw.slice(0, eq), raw.slice(eq + 1)]);
      i += 1;
    } else {
      pubPaths.push(rest[i]);
    }
  }
  return {pubPaths, revokedIds, roleBindings};
}

function parseNonNegIntFlag(flagName: string, raw: string | undefined): number {
  if (raw === undefined || !/^\d+$/.test(raw)) {
    throw new Error(`${flagName} requires a non-negative integer, got: ${String(raw)}`);
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new Error(`${flagName} out of safe non-negative integer range: ${raw}`);
  }
  return n;
}

export function runCli(argv: string[]): number {
  let jsonMode = false;
  let failOnStepupRequired = false;
  const diffFiles: string[] = [];
  let maxAgeSeconds: number | undefined;
  let nowEpoch: number | undefined;
  let maxFutureSkewSeconds = 60;
  let expectedSysmlSha256: string | undefined;
  let expectedSubjectCount: number | undefined;
  const requiredSubjects: string[] = [];
  let emitStatementPath: string | undefined;
  let minSignatures: number | undefined;
  const requiredSigners: string[] = [];
  const requiredRoles: string[] = [];
  let policyPath: string | undefined;
  let signedPolicyPath: string | undefined;
  const requiredPolicyRoles: string[] = [];
  let minPolicyVersion: number | undefined;
  const cleanArgs: string[] = [];
  try {
    for (let i = 0; i < argv.length; i += 1) {
      const a = argv[i];
      if (a === '--json') {
        jsonMode = true;
      } else if (a === '--fail-on-stepup-required') {
        failOnStepupRequired = true;
      } else if (a === '--file') {
        const val = argv[i + 1];
        if (typeof val !== 'string' || val.length === 0) {
          throw new Error('--file requires a non-empty file path argument');
        }
        diffFiles.push(val);
        i += 1;
      } else if (a === '--max-age-seconds') {
        maxAgeSeconds = parseNonNegIntFlag('--max-age-seconds', argv[i + 1]);
        i += 1;
      } else if (a === '--now-epoch') {
        nowEpoch = parseNonNegIntFlag('--now-epoch', argv[i + 1]);
        i += 1;
      } else if (a === '--max-future-skew-seconds') {
        maxFutureSkewSeconds = parseNonNegIntFlag('--max-future-skew-seconds', argv[i + 1]);
        i += 1;
      } else if (a === '--expected-sysml-sha256') {
        const val = argv[i + 1];
        if (typeof val !== 'string' || val.length === 0) {
          throw new Error('--expected-sysml-sha256 requires a non-empty digest argument');
        }
        expectedSysmlSha256 = val;
        i += 1;
      } else if (a === '--expected-subject-count') {
        const n = parseNonNegIntFlag('--expected-subject-count', argv[i + 1]);
        if (n < 1) throw new Error('--expected-subject-count must be >= 1');
        expectedSubjectCount = n;
        i += 1;
      } else if (a === '--require-subject') {
        const val = argv[i + 1];
        if (typeof val !== 'string' || val.length === 0) {
          throw new Error('--require-subject requires a non-empty subjectKey argument');
        }
        if (!requiredSubjects.includes(val)) requiredSubjects.push(val);
        i += 1;
      } else if (a === '--emit-statement') {
        const val = argv[i + 1];
        if (typeof val !== 'string' || val.length === 0) {
          throw new Error('--emit-statement requires a non-empty output file path');
        }
        emitStatementPath = val;
        i += 1;
      } else if (a === '--min-signatures') {
        const n = parseNonNegIntFlag('--min-signatures', argv[i + 1]);
        if (n < 1) throw new Error('--min-signatures must be >= 1');
        minSignatures = n;
        i += 1;
      } else if (a === '--require-signer') {
        const val = argv[i + 1];
        if (typeof val !== 'string' || val.length === 0) {
          throw new Error('--require-signer requires a non-empty keyId argument');
        }
        if (!requiredSigners.includes(val)) requiredSigners.push(val);
        i += 1;
      } else if (a === '--require-role') {
        const val = argv[i + 1];
        if (typeof val !== 'string' || val.length === 0) {
          throw new Error('--require-role requires a non-empty role name');
        }
        if (!requiredRoles.includes(val)) requiredRoles.push(val);
        i += 1;
      } else if (a === '--policy') {
        const val = argv[i + 1];
        if (typeof val !== 'string' || val.length === 0) {
          throw new Error('--policy requires a non-empty policy manifest path');
        }
        policyPath = val;
        i += 1;
      } else if (a === '--signed-policy') {
        const val = argv[i + 1];
        if (typeof val !== 'string' || val.length === 0) {
          throw new Error('--signed-policy requires a non-empty signed policy envelope path');
        }
        signedPolicyPath = val;
        i += 1;
      } else if (a === '--require-policy-role') {
        const val = argv[i + 1];
        if (typeof val !== 'string' || val.length === 0) {
          throw new Error('--require-policy-role requires a non-empty role name');
        }
        if (!requiredPolicyRoles.includes(val)) requiredPolicyRoles.push(val);
        i += 1;
      } else if (a === '--min-policy-version') {
        const n = parseNonNegIntFlag('--min-policy-version', argv[i + 1]);
        if (n < 1) throw new Error('--min-policy-version must be >= 1');
        minPolicyVersion = n;
        i += 1;
      } else {
        cleanArgs.push(a);
      }
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (jsonMode) emitJsonResult(false, 'cli-parse', '', '', msg);
    else process.stderr.write(`ERROR: ${msg}\n`);
    return 1;
  }
  if (cleanArgs.length === 0) {
    process.stderr.write(
      'usage: [--json] --verify-report|--verify-fleet|--verify-fleet-bundle|--verify-dsse-statement|--verify-cache <artifact.json> <trust-store.json>\n',
    );
    return 1;
  }
  if (policyPath !== undefined && signedPolicyPath !== undefined) {
    const msg = 'Cannot combine --policy and --signed-policy';
    if (jsonMode) emitJsonResult(false, 'policy-load', signedPolicyPath, policyPath, msg);
    else process.stderr.write(`ERROR: ${msg}\n`);
    return 1;
  }
  const rawCliPolicyOpts: FleetVerifyOptions = {
    expectedSysmlSha256,
    expectedSubjectCount,
    requiredSubjects: requiredSubjects.length > 0 ? requiredSubjects : undefined,
    minSignatures,
    requiredSigners: requiredSigners.length > 0 ? requiredSigners : undefined,
    requiredRoles: requiredRoles.length > 0 ? requiredRoles : undefined,
  };
  let loadedPolicy: AuditPolicyManifest | null = null;
  let mergedPolicyOpts: FleetVerifyOptions = rawCliPolicyOpts;
  if (policyPath !== undefined) {
    try {
      loadedPolicy = loadAuditPolicyJson(policyPath);
      assertPolicyFreshnessAndVersion(loadedPolicy, minPolicyVersion, nowEpoch);
      mergedPolicyOpts = mergeAuditPolicyStrict(loadedPolicy, mergedPolicyOpts);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (jsonMode) emitJsonResult(false, 'policy-load', policyPath, policyPath, `audit policy error: ${msg}`);
      else process.stderr.write(`ERROR: ${msg}\n`);
      return 1;
    }
  }
  const mode = cleanArgs[0];

  if (mode === '--check-governance-core-diff') {
    const extraArgs = cleanArgs.slice(1);
    const badFlag = extraArgs.find((a) => a.startsWith('-'));
    if (badFlag !== undefined) {
      const msg = `Unknown --check-governance-core-diff option (fail-closed typo guard): ${badFlag}`;
      if (jsonMode) emitJsonResult(false, 'governance-core-diff', badFlag, '', msg);
      else process.stderr.write(`ERROR: ${msg}\n`);
      return 1;
    }
    const allPaths = [...diffFiles, ...extraArgs];
    const audit = evaluateGovernanceCoreDiff(allPaths);
    const blocked = failOnStepupRequired && audit.requiresHumanStepUp;
    const ok = !blocked;
    if (jsonMode) {
      process.stdout.write(`${JSON.stringify({...audit, ok, failOnStepupRequired})}\n`);
    } else if (blocked) {
      process.stderr.write(
        `AI-GOVERNANCE-CORE-STEPUP-REQUIRED touched=${audit.touchedPaths.join(',')} hostile=${audit.hostilePaths.join(',')}\n`,
      );
    } else if (audit.requiresHumanStepUp) {
      process.stdout.write(
        `AI-GOVERNANCE-CORE-DIFF-AUDIT-WARN touched=${audit.touchedPaths.join(',')} nextAction=${audit.nextAction}\n`,
      );
    } else {
      process.stdout.write(
        `AI-GOVERNANCE-CORE-DIFF-AUDIT-OK checked=${audit.checkedFileCount} touchedGovernanceCore=false\n`,
      );
    }
    return blocked ? 1 : 0;
  }

  if (mode === '--export-trust-bundle') {
    if (cleanArgs.length < 3) {
      process.stderr.write('usage: [--json] --export-trust-bundle <out.json> [--revoke <keyId>]... <pub1.pem>...\n');
      return 1;
    }
    const outPath = cleanArgs[1];
    try {
      const {pubPaths, revokedIds, roleBindings} = parseExportArgs(cleanArgs.slice(2));
      const {active, revoked} = exportTrustBundleOffline(outPath, pubPaths, revokedIds, roleBindings);
      if (jsonMode) {
        emitJsonResult(true, 'export-trust-bundle', outPath, outPath, 'exported-inline-pem-trust-bundle', {
          inlinePem: true,
          activeKeyIds: active,
          revokedKeyIds: revoked,
        });
      } else {
        process.stdout.write(
          `MULTI-METHOD-EXPORT-TRUST-BUNDLE-OK ${outPath} active=${active.length} revoked=${revoked.length}\n`,
        );
      }
      return 0;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (jsonMode) emitJsonResult(false, 'export-trust-bundle', outPath, outPath, `export-trust-bundle failed: ${msg}`);
      else process.stderr.write(`ERROR: ${msg}\n`);
      return 1;
    }
  }

  if (mode === '--pack-fleet-bundle') {
    if (cleanArgs.length !== 3) {
      process.stderr.write('usage: [--json] --pack-fleet-bundle <fleet-report.json> <out-bundle.json>\n');
      return 1;
    }
    const fleetPath = cleanArgs[1];
    const outPath = cleanArgs[2];
    try {
      const count = packFleetBundleOffline(fleetPath, outPath);
      if (jsonMode) {
        emitJsonResult(true, 'pack-fleet-bundle', fleetPath, outPath, 'packed-fleet-evidence-bundle', {subjects: count});
      } else {
        process.stdout.write(`MULTI-METHOD-PACK-FLEET-BUNDLE-OK ${outPath} subjects=${count}\n`);
      }
      return 0;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (jsonMode) emitJsonResult(false, 'pack-fleet-bundle', fleetPath, outPath, `pack-fleet-bundle failed: ${msg}`);
      else process.stderr.write(`ERROR: ${msg}\n`);
      return 1;
    }
  }

  if (mode === '--cosign-dsse-statement') {
    if (cleanArgs.length !== 6) {
      process.stderr.write(
        'usage: [--json] --cosign-dsse-statement <in.dsse.json> <priv.pem> <pub.pem> <trust-store.json> <out.dsse.json>\n',
      );
      return 1;
    }
    const [, inDsse, privPem, pubPem, storePath, outDsse] = cleanArgs;
    try {
      const tp = loadTrustStoreJsonLite(storePath);
      const res = cosignDsseStatementOffline(inDsse, privPem, pubPem, tp, outDsse, mergedPolicyOpts);
      if (jsonMode) {
        emitJsonResult(true, 'cosign-dsse-statement', outDsse, storePath, 'cosigned-dsse-v1-intoto-statement', {
          cosignerKeyId: res.cosignerKeyId,
          verifiedKeyIds: res.verifiedKeyIds,
          signatureCount: res.signatureCount,
        });
      } else {
        process.stdout.write(
          `MULTI-METHOD-COSIGN-DSSE-STATEMENT-OK ${outDsse} cosigner=${res.cosignerKeyId} verified=${res.verifiedKeyIds.length}\n`,
        );
      }
      return 0;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (jsonMode) emitJsonResult(false, 'cosign-dsse-statement', inDsse, storePath, `cosign-dsse-statement failed: ${msg}`);
      else process.stderr.write(`ERROR: ${msg}\n`);
      return 1;
    }
  }

  if (mode === '--sign-policy') {
    if (cleanArgs.length !== 6) {
      process.stderr.write(
        'usage: [--json] --sign-policy <in-policy.json> <priv.pem> <pub.pem> <trust-store.json> <out-policy.dsse.json>\n',
      );
      return 1;
    }
    const [, inPol, privPem, pubPem, storePath, outDsse] = cleanArgs;
    try {
      const tp = loadTrustStoreJsonLite(storePath);
      const res = signAuditPolicyOffline(inPol, privPem, pubPem, tp, outDsse);
      if (jsonMode) {
        emitJsonResult(true, 'sign-policy', outDsse, storePath, 'signed-dsse-v1-audit-policy', {
          signerKeyId: res.signerKeyId,
          verifiedKeyIds: res.verifiedKeyIds,
          verifiedRoles: res.verifiedRoles,
        });
      } else {
        process.stdout.write(`MULTI-METHOD-SIGN-POLICY-OK ${outDsse} signer=${res.signerKeyId}\n`);
      }
      return 0;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (jsonMode) emitJsonResult(false, 'sign-policy', inPol, storePath, `sign-policy failed: ${msg}`);
      else process.stderr.write(`ERROR: ${msg}\n`);
      return 1;
    }
  }

  if (mode === '--verify-trust-store') {
    if (cleanArgs.length !== 2) {
      process.stderr.write('usage: [--json] --verify-trust-store <trust-store.json>\n');
      return 1;
    }
    const storePath = cleanArgs[1];
    let trustPair: TrustPair;
    try {
      trustPair = loadTrustStoreJsonLite(storePath);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (jsonMode) emitJsonResult(false, 'verify-trust-store', storePath, storePath, `trust-store load failed: ${msg}`);
      else process.stderr.write(`ERROR: ${msg}\n`);
      return 1;
    }
    const revoked = [...trustPair.revoked].sort(codePointCompare);
    const active = trustPair.trusted
      .map(([kid]) => kid)
      .filter((kid) => !revoked.includes(kid))
      .sort(codePointCompare);
    if (active.length > 0) {
      if (jsonMode) {
        const keyRoles = trustPair.keyRoles ?? {};
        emitJsonResult(true, 'verify-trust-store', storePath, storePath, 'trust-store-valid-with-active-keys', {
          activeKeyIds: active,
          revokedKeyIds: revoked,
          ...(Object.keys(keyRoles).length > 0 ? {keyRoles} : {}),
        });
      } else {
        process.stdout.write(
          `MULTI-METHOD-VERIFY-TRUST-STORE-OK ${storePath} active=${active.length} revoked=${revoked.length}\n`,
        );
      }
      return 0;
    }
    if (jsonMode) {
      emitJsonResult(false, 'verify-trust-store', storePath, storePath, 'trust-store has zero active unrevoked keys', {
        activeKeyIds: [],
        revokedKeyIds: revoked,
      });
    } else {
      process.stderr.write(`ERROR: trust-store has zero active unrevoked keys: ${storePath}\n`);
    }
    return 1;
  }

  if (cleanArgs.length !== 3) {
    process.stderr.write(
      'usage: [--json] --verify-report|--verify-fleet|--verify-fleet-bundle|--verify-dsse-statement|--verify-cache <artifact.json> <trust-store.json>\n',
    );
    return 1;
  }
  const targetPath = cleanArgs[1];
  const storePath = cleanArgs[2];
  let trustPair: TrustPair;
  try {
    trustPair = loadTrustStoreJsonLite(storePath);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (jsonMode) emitJsonResult(false, mode, targetPath, storePath, `trust-store load failed: ${msg}`);
    else process.stderr.write(`ERROR: ${msg}\n`);
    return 1;
  }

  if (mode === '--verify-report') {
    if (verifyReportOffline(targetPath, trustPair)) {
      if (jsonMode) emitJsonResult(true, 'verify-report', targetPath, storePath, 'authentic-admitted-report');
      else process.stdout.write(`MULTI-METHOD-VERIFY-REPORT-OK ${targetPath}\n`);
      return 0;
    }
    if (jsonMode) emitJsonResult(false, 'verify-report', targetPath, storePath, 'offline report verification failed');
    else process.stderr.write(`ERROR: offline report verification failed: ${targetPath}\n`);
    return 1;
  }

  let signedPolicyMeta: VerifiedSignedAuditPolicy | null = null;
  if (signedPolicyPath !== undefined) {
    try {
      signedPolicyMeta = loadSignedAuditPolicyJson(signedPolicyPath, trustPair, requiredPolicyRoles);
      assertPolicyFreshnessAndVersion(signedPolicyMeta.policy, minPolicyVersion, nowEpoch);
      mergedPolicyOpts = mergeAuditPolicyStrict(signedPolicyMeta.policy, rawCliPolicyOpts);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (jsonMode) {
        emitJsonResult(false, 'signed-policy-load', signedPolicyPath, storePath, `signed audit policy error: ${msg}`);
      } else {
        process.stderr.write(`ERROR: ${msg}\n`);
      }
      return 1;
    }
  }

  const fleetOpts: FleetVerifyOptions = mergedPolicyOpts;
  const fleetJsonExtra = (): Record<string, unknown> => {
    const extra: Record<string, unknown> = {};
    if (fleetOpts.expectedSysmlSha256 !== undefined) extra.expectedSysmlSha256 = fleetOpts.expectedSysmlSha256;
    if (fleetOpts.expectedSubjectCount !== undefined) extra.expectedSubjectCount = fleetOpts.expectedSubjectCount;
    if (fleetOpts.requiredSubjects && fleetOpts.requiredSubjects.length > 0) {
      extra.requiredSubjects = [...fleetOpts.requiredSubjects].sort(codePointCompare);
    }
    if (fleetOpts.minSignatures !== undefined && fleetOpts.minSignatures > 1) {
      extra.minSignatures = fleetOpts.minSignatures;
    }
    if (fleetOpts.requiredSigners && fleetOpts.requiredSigners.length > 0) {
      extra.requiredSigners = [...fleetOpts.requiredSigners].sort(codePointCompare);
    }
    if (fleetOpts.requiredRoles && fleetOpts.requiredRoles.length > 0) {
      extra.requiredRoles = [...fleetOpts.requiredRoles].sort(codePointCompare);
    }
    if (policyPath !== undefined) extra.policyPath = policyPath;
    const activePol = signedPolicyMeta?.policy ?? loadedPolicy;
    if (activePol?.policyVersion !== undefined) extra.policyVersion = activePol.policyVersion;
    if (activePol?.notAfterEpoch !== undefined) extra.policyNotAfterEpoch = activePol.notAfterEpoch;
    if (signedPolicyPath !== undefined && signedPolicyMeta !== null) {
      extra.signedPolicyPath = signedPolicyPath;
      extra.policySignerKeyIds = signedPolicyMeta.verifiedKeyIds;
      if (signedPolicyMeta.verifiedRoles.length > 0) {
        extra.policySignerRoles = signedPolicyMeta.verifiedRoles;
      }
    }
    return extra;
  };

  if (mode === '--verify-fleet') {
    if (verifyFleetOffline(targetPath, trustPair, fleetOpts)) {
      if (jsonMode) {
        emitJsonResult(true, 'verify-fleet', targetPath, storePath, 'authentic-2-level-merkle-fleet', fleetJsonExtra());
      } else {
        process.stdout.write(`MULTI-METHOD-VERIFY-FLEET-OK ${targetPath}\n`);
      }
      return 0;
    }
    if (jsonMode) emitJsonResult(false, 'verify-fleet', targetPath, storePath, 'offline fleet verification failed');
    else process.stderr.write(`ERROR: offline fleet verification failed: ${targetPath}\n`);
    return 1;
  }

  if (mode === '--verify-fleet-bundle') {
    const summary = inspectFleetBundleVerified(targetPath, trustPair, fleetOpts);
    if (summary !== null) {
      if (emitStatementPath !== undefined) {
        try {
          emitIntotoVerificationStatement(emitStatementPath, summary);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (jsonMode) emitJsonResult(false, 'verify-fleet-bundle', targetPath, storePath, `statement export failed: ${msg}`);
          else process.stderr.write(`ERROR: statement export failed: ${msg}\n`);
          return 1;
        }
      }
      if (jsonMode) {
        emitJsonResult(true, 'verify-fleet-bundle', targetPath, storePath, 'authentic-self-contained-fleet-bundle', {
          ...fleetJsonExtra(),
          ...(emitStatementPath !== undefined ? {statementPath: emitStatementPath} : {}),
          fleetId: summary.fleetId,
          sysmlSha256: summary.sysmlSha256,
          fleetPayloadSha256: summary.fleetPayloadSha256,
          rootKeyId: summary.rootKeyId,
          subjectCount: summary.subjectCount,
          verifiedSubjects: summary.verifiedSubjects,
        });
      } else {
        const suffix = emitStatementPath !== undefined ? ` statement=${emitStatementPath}` : '';
        process.stdout.write(`MULTI-METHOD-VERIFY-FLEET-BUNDLE-OK ${targetPath}${suffix}\n`);
      }
      return 0;
    }
    if (jsonMode) emitJsonResult(false, 'verify-fleet-bundle', targetPath, storePath, 'offline fleet bundle verification failed');
    else process.stderr.write(`ERROR: offline fleet bundle verification failed: ${targetPath}\n`);
    return 1;
  }

  if (mode === '--verify-dsse-statement') {
    const summary = inspectDsseStatementVerified(targetPath, trustPair, fleetOpts);
    if (summary !== null) {
      if (jsonMode) {
        emitJsonResult(true, 'verify-dsse-statement', targetPath, storePath, 'authentic-dsse-v1-intoto-statement', {
          ...fleetJsonExtra(),
          fleetId: summary.fleetId,
          sysmlSha256: summary.sysmlSha256,
          fleetPayloadSha256: summary.fleetPayloadSha256,
          rootKeyId: summary.rootKeyId,
          verifiedKeyIds: summary.verifiedKeyIds,
          ...(summary.verifiedRoles.length > 0 || requiredRoles.length > 0
            ? {verifiedRoles: summary.verifiedRoles}
            : {}),
          subjectCount: summary.subjectCount,
          verifiedSubjects: summary.verifiedSubjects,
        });
      } else {
        process.stdout.write(`MULTI-METHOD-VERIFY-DSSE-STATEMENT-OK ${targetPath}\n`);
      }
      return 0;
    }
    if (jsonMode) {
      emitJsonResult(false, 'verify-dsse-statement', targetPath, storePath, 'offline DSSE v1 in-toto statement verification failed');
    } else {
      process.stderr.write(`ERROR: offline DSSE v1 in-toto statement verification failed: ${targetPath}\n`);
    }
    return 1;
  }

  if (mode === '--verify-cache') {
    const effNow = nowEpoch ?? Math.floor(Date.now() / 1000);
    const n = verifyCacheOffline(targetPath, trustPair, {
      maxAgeSeconds,
      nowEpoch: effNow,
      maxFutureSkewSeconds,
    });
    if (n !== null) {
      if (jsonMode) {
        const extra: Record<string, unknown> =
          maxAgeSeconds !== undefined ? {entries: n, maxAgeSeconds, nowEpoch: effNow} : {entries: n};
        emitJsonResult(true, 'verify-cache', targetPath, storePath, 'all-cache-witnesses-verified', extra);
      } else {
        process.stdout.write(`MULTI-METHOD-VERIFY-CACHE-OK ${targetPath} entries=${n}\n`);
      }
      return 0;
    }
    if (jsonMode) emitJsonResult(false, 'verify-cache', targetPath, storePath, 'offline cache verification failed');
    else process.stderr.write(`ERROR: offline cache verification failed: ${targetPath}\n`);
    return 1;
  }

  process.stderr.write(`ERROR: unknown mode ${mode}\n`);
  return 1;
}

if (import.meta.main) {
  process.exit(runCli(process.argv.slice(2)));
}
