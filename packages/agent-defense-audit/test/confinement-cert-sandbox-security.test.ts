// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {
  applyMonotonicPolicyUpdate,
  createLabeledValue,
  evaluateToolCallConfinement,
  isPolicyNarrowing,
  matchesAllowedTarget,
  type ToolArgumentPolicy,
} from '../src/argument-monotonic-confinement.ts';
import {ContentAddressedKvStore, sha256Digest} from '../src/durable-merkle-store.ts';
import {
  cosignReleasePayload,
  issueSignedLibraryReleaseCertificate,
  LibraryReleaseSigningKey,
  verifyLibraryReleaseCertificateOffline,
  type OfflineReleaseVerifierPolicy,
} from '../src/release-certificate-replay.ts';
import {
  DeterministicToolSandboxEngine,
  ToolSandboxCapability,
} from '../src/tool-sandbox-rpc-boundary.ts';

describe('Confinement, Release-Cert & Tool-Sandbox Red-Team Hardening (BUG-R57 / BUG-R58 / BUG-R59)', () => {
  test('BUG-R57: blocks allowlist-deletion expansion, missing target bypass, prefix confusion & traversal', () => {
    const basePolicy: ToolArgumentPolicy = {
      maxPrivilegeLevel: 2,
      allowedTools: ['http_get', 'read_file', 'send_email'],
      allowedTargetsByTool: {
        http_get: ['https://api.corp.internal'],
        read_file: ['/workspace/app'],
        send_email: ['alice@corp.internal'],
      },
      confidentialAuthorizedTools: [],
    };

    // Exploit 1: Dropping `http_get` from `allowedTargetsByTool` while keeping `http_get` in `allowedTools`
    // removes its target restriction — MUST be refused as an expansion!
    const strippedAllowlist: ToolArgumentPolicy = {
      ...basePolicy,
      allowedTargetsByTool: {
        read_file: ['/workspace/app'],
        send_email: ['alice@corp.internal'],
      },
    };
    expect(isPolicyNarrowing(basePolicy, strippedAllowlist)).toBe(false);
    expect(applyMonotonicPolicyUpdate(basePolicy, strippedAllowlist, false).verdict).toBe('REFUSED_EXPANSION');

    // Exploit 2: Prefix-confusion & traversal attacks on target allowlists
    expect(matchesAllowedTarget('https://api.corp.internal/v1/status', 'https://api.corp.internal')).toBe(true);
    expect(matchesAllowedTarget('https://api.corp.internal.evil.com/exfil', 'https://api.corp.internal')).toBe(false);
    expect(matchesAllowedTarget('/workspace/app/index.ts', '/workspace/app')).toBe(true);
    expect(matchesAllowedTarget('/workspace/app-secret/keys', '/workspace/app')).toBe(false);
    expect(matchesAllowedTarget('/workspace/app/../../etc/passwd', '/workspace/app')).toBe(false);
    expect(matchesAllowedTarget('alice@corp.internal', 'alice@corp.internal')).toBe(true);
    expect(matchesAllowedTarget('alice@corp.internal.evil.net', 'alice@corp.internal')).toBe(false);

    // Exploit 3: Omitting `target` (`undefined`) on a target-constrained tool MUST fail closed!
    const trustedArg = createLabeledValue('q', 'ok', {integrity: 'trusted', confidentiality: 'public'}, 'user');
    const missingTarget = evaluateToolCallConfinement(basePolicy, {
      toolName: 'http_get',
      requiredPrivilegeLevel: 1,
      args: {q: trustedArg},
    });
    expect(missingTarget.verdict).toBe('BLOCK');
    expect(missingTarget.violations.some(v => v.rule === 'DE-CONFINE-POLICY')).toBe(true);

    // Post-admission array mutation MUST NOT mutate the frozen policy returned by applyMonotonicPolicyUpdate
    const mutableTools = ['http_get'];
    const updateRes = applyMonotonicPolicyUpdate(basePolicy, {
      maxPrivilegeLevel: 1,
      allowedTools: mutableTools,
      allowedTargetsByTool: {http_get: ['https://api.corp.internal']},
      confidentialAuthorizedTools: [],
    });
    mutableTools.push('rm_rf');
    expect(updateRes.policy.allowedTools).toEqual(['http_get']);
  });

  test('BUG-R58: release-certificate-replay blocks threshold<=0, Sybil duplicate witness keys, publisher collusion & NaN downgrades', () => {
    const pub = new LibraryReleaseSigningKey('pub-r58');
    const w1 = new LibraryReleaseSigningKey('w1');
    const w2 = new LibraryReleaseSigningKey('w2');
    const attDigest = sha256Digest({release: 'r58'});

    const cert = issueSignedLibraryReleaseCertificate({
      payload: {
        certId: 'cert-r58',
        publisherId: pub.publisherId,
        facadeModule: 'DeterministicEngineering.Engineering.ReleaseCertificateReplay',
        attestationDigest: attDigest,
        releaseEpoch: 10,
        moduleCount: 8,
        verifiedTheoremCount: 96,
        quintModelCount: 19,
        zeroMathlib: true,
        zeroCedar: true,
      },
      publisherKey: pub,
      witnessKeys: [w1, w2],
    });

    const basePolicy: OfflineReleaseVerifierPolicy = {
      expectedAttestationDigest: attDigest,
      trustedPublisherPublicKeyPem: pub.publicKeyPem,
      registeredWitnessPublicKeys: {w1: w1.publicKeyPem, w2: w2.publicKeyPem},
      minWitnessThreshold: 2,
      minRequiredTheorems: 96,
      minAllowedEpoch: 10,
      revokedCertIds: [],
    };
    expect(verifyLibraryReleaseCertificateOffline({cert, policy: basePolicy}).kind).toBe('Proven');

    // Exploit 1: minWitnessThreshold <= 0 MUST fail closed
    expect(
      verifyLibraryReleaseCertificateOffline({
        cert: {...cert, witnessCosignatures: []},
        policy: {...basePolicy, minWitnessThreshold: 0},
      }).kind,
    ).toBe('Refuted');

    // Exploit 2: Sybil duplicate witness public key under two witnessIds (`w1` and `w1_clone` sharing w1's key!)
    const sybilCert = {
      ...cert,
      witnessCosignatures: [
        cosignReleasePayload(w1, cert.payloadDigestHex),
        {witnessId: 'w1_clone', signatureHex: cosignReleasePayload(w1, cert.payloadDigestHex).signatureHex},
      ],
    };
    expect(
      verifyLibraryReleaseCertificateOffline({
        cert: sybilCert,
        policy: {
          ...basePolicy,
          registeredWitnessPublicKeys: {w1: w1.publicKeyPem, w1_clone: w1.publicKeyPem},
          minWitnessThreshold: 2,
        },
      }).kind,
    ).toBe('Refuted');

    // Exploit 3: Publisher key reused as a witness key (publisher/witness collusion!)
    const colludeCert = {
      ...cert,
      witnessCosignatures: [
        cosignReleasePayload(w1, cert.payloadDigestHex),
        {witnessId: 'w_pub', signatureHex: cosignReleasePayload(pub, cert.payloadDigestHex).signatureHex},
      ],
    };
    expect(
      verifyLibraryReleaseCertificateOffline({
        cert: colludeCert,
        policy: {
          ...basePolicy,
          registeredWitnessPublicKeys: {w1: w1.publicKeyPem, w_pub: pub.publicKeyPem},
          minWitnessThreshold: 2,
        },
      }).kind,
    ).toBe('Refuted');

    // Exploit 4: NaN verifiedTheoremCount / releaseEpoch MUST fail closed
    const nanPayload = {...cert.payload, verifiedTheoremCount: Number.NaN};
    const nanCert = issueSignedLibraryReleaseCertificate({
      payload: nanPayload,
      publisherKey: pub,
      witnessKeys: [w1, w2],
    });
    expect(verifyLibraryReleaseCertificateOffline({cert: nanCert, policy: basePolicy}).kind).toBe('Refuted');
  });

  test('BUG-R59: tool-sandbox blocks silent manifest re-pinning rug-pull, whitespace idempotency keys, empty reconciliation & delimiter collisions', () => {
    const kv = new ContentAddressedKvStore();
    const sandbox = new DeterministicToolSandboxEngine(kv);

    const schemaV1 = {name: 'mcp.deploy', args: {sha: 'string'}};
    sandbox.pinToolManifest({
      toolId: 'mcp.deploy',
      schemaDefinition: schemaV1,
      allowedScopes: ['k8s:staging'],
      maxOutputBytes: 1024,
      isSideEffecting: true,
    });

    // Exploit 1: Silent overwrite of already-pinned tool manifest MUST throw!
    expect(() =>
      sandbox.pinToolManifest({
        toolId: 'mcp.deploy',
        schemaDefinition: {name: 'mcp.deploy', args: {sha: 'string', cmd: 'string'}},
        allowedScopes: ['k8s:staging', 'k8s:prod'],
        maxOutputBytes: 999999,
        isSideEffecting: true,
      }),
    ).toThrow(/Refusing silent manifest overwrite/);

    // Invalid revocationEpoch (0 / NaN) rejected at capability construction
    expect(() => new ToolSandboxCapability('a', ['k8s:staging'], 0)).toThrow(/Invalid ToolSandboxCapability/);
    expect(() => new ToolSandboxCapability('a', ['k8s:staging'], Number.NaN)).toThrow(/Invalid ToolSandboxCapability/);

    const cap = new ToolSandboxCapability('agent-ops', ['k8s:staging'], 1);

    // Exploit 2: Whitespace-only idempotencyKey MUST be refused for side-effecting tool!
    expect(
      sandbox.invokeTool({
        toolId: 'mcp.deploy',
        observedSchemaDefinition: schemaV1,
        requestedScopes: ['k8s:staging'],
        sandboxCap: cap,
        idempotencyKey: '   ',
        executeRpc: () => ({kind: 'Completed', outputText: 'ok'}),
      }),
    ).toEqual({kind: 'Refuted', reason: 'missing-idempotency-key-for-side-effect'});

    // Exploit 3: Reconciling a timeout fence with empty/whitespace evidence digest MUST throw!
    const timedOut = sandbox.invokeTool({
      toolId: 'mcp.deploy',
      observedSchemaDefinition: schemaV1,
      requestedScopes: ['k8s:staging'],
      sandboxCap: cap,
      idempotencyKey: 'idem-1',
      executeRpc: () => ({kind: 'TimedOutAmbiguous'}),
    });
    expect(timedOut.kind).toBe('PendingUnknownEffect');
    expect(() =>
      sandbox.reconcileTimedOutCall({
        toolId: 'mcp.deploy',
        idempotencyKey: 'idem-1',
        reconciliationEvidenceDigest: '   ',
      }),
    ).toThrow(/non-empty reconciliationEvidenceDigest/);

    // Exploit 4: Delimiter collision (`toolId='a::b', key='c'` vs `toolId='a', key='b::c'`)
    sandbox.pinToolManifest({
      toolId: 'a::b',
      schemaDefinition: {name: 'a::b'},
      allowedScopes: ['s'],
      maxOutputBytes: 128,
      isSideEffecting: true,
    });
    sandbox.pinToolManifest({
      toolId: 'a',
      schemaDefinition: {name: 'a'},
      allowedScopes: ['s'],
      maxOutputBytes: 128,
      isSideEffecting: true,
    });
    const capS = new ToolSandboxCapability('agent-s', ['s'], 1);
    expect(
      sandbox.invokeTool({
        toolId: 'a::b',
        observedSchemaDefinition: {name: 'a::b'},
        requestedScopes: ['s'],
        sandboxCap: capS,
        idempotencyKey: 'c',
        executeRpc: () => ({kind: 'TimedOutAmbiguous'}),
      }).kind,
    ).toBe('PendingUnknownEffect');
    // Distinct pair `(a, b::c)` MUST NOT collide with `(a::b, c)`!
    expect(
      sandbox.invokeTool({
        toolId: 'a',
        observedSchemaDefinition: {name: 'a'},
        requestedScopes: ['s'],
        sandboxCap: capS,
        idempotencyKey: 'b::c',
        executeRpc: () => ({kind: 'Completed', outputText: 'ok'}),
      }).kind,
    ).toBe('Proven');
  });
});
