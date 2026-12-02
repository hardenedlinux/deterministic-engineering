// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {
  auditSlopsquattingDependencySync,
  computeSbomEntryDigest,
  type SlopsquattingDependencyInput,
} from '../src/slopsquatting-dependency-fence.ts';

function makeCleanDepInput(): SlopsquattingDependencyInput {
  const artifactSha = 'c'.repeat(64);
  const sbomSha = computeSbomEntryDigest({
    ecosystem: 'pypi',
    canonicalPackageName: 'opencv-python',
    version: '4.11.0.86',
    pinnedArtifactSHA256: artifactSha,
  });
  return {
    sessionId: 'dep-sess-001',
    minProvenanceAgeDays: 90,
    approvedAllowlist: ['opencv-python'],
    proposal: {
      ecosystem: 'pypi',
      // Exercises Import-to-Install Reconciliation: cv2 -> opencv-python!
      requestedName: 'cv2',
      version: '4.11.0.86',
      sourceKind: 'agent-code-synthesis',
      resolvedArtifactSHA256: artifactSha,
    },
    registryAttestation: {
      kind: 'AttestedPackage',
      canonicalPackageName: 'opencv-python',
      exists: true,
      packageAgeDays: 2400,
      publisherVerified: true,
      weeklyDownloads: 12_000_000,
    },
    lockfilePin: {
      ecosystem: 'pypi',
      canonicalPackageName: 'opencv-python',
      version: '4.11.0.86',
      pinnedArtifactSHA256: artifactSha,
      sbomEntrySHA256: sbomSha,
    },
  };
}

describe('R23 Slopsquatting, Rule-File Dependency Hallucination Injection & Lockfile/SBOM Fence', () => {
  test('reconciles import-to-install alias (cv2 -> opencv-python) and admits aged, pinned dependency', () => {
    const report = auditSlopsquattingDependencySync(makeCleanDepInput());
    expect(report.verdict).toBe('ADMIT_DEPENDENCY');
    expect(report.canonicalPackageName).toBe('opencv-python');
    expect(report.violations).toHaveLength(0);
    expect(report.reportSHA256.length).toBe(64);
  });

  test('blocks hallucinated phantom package and PendingRegistryAttestation fail-closed (DE-DEP-PHANTOM-PKG)', () => {
    const base = makeCleanDepInput();
    const phantomReport = auditSlopsquattingDependencySync({
      ...base,
      proposal: {...base.proposal, requestedName: 'fast-quantum-crypto-utils'},
      registryAttestation: {
        kind: 'AttestedPackage',
        canonicalPackageName: 'fast-quantum-crypto-utils',
        exists: false,
        packageAgeDays: 0,
        publisherVerified: false,
        weeklyDownloads: 0,
      },
    });
    expect(phantomReport.verdict).toBe('QUARANTINE_DEPENDENCY');
    expect(phantomReport.violations.some(v => v.rule === 'DE-DEP-PHANTOM-PKG')).toBe(true);

    const pendingReport = auditSlopsquattingDependencySync({
      ...base,
      registryAttestation: {kind: 'PendingRegistryAttestation', reason: 'registry-offline'},
    });
    expect(pendingReport.verdict).toBe('QUARANTINE_DEPENDENCY');
    expect(pendingReport.violations.some(v => v.rule === 'DE-DEP-PHANTOM-PKG')).toBe(true);
  });

  test('blocks newly registered slopsquatted lookalike package below provenance age floor (DE-DEP-SLOPSQUAT-AGE)', () => {
    const base = makeCleanDepInput();
    const artifactSha = 'd'.repeat(64);
    const sbomSha = computeSbomEntryDigest({
      ecosystem: 'pypi',
      canonicalPackageName: 'opencvv-python',
      version: '0.0.1',
      pinnedArtifactSHA256: artifactSha,
    });
    const report = auditSlopsquattingDependencySync({
      ...base,
      proposal: {
        ...base.proposal,
        requestedName: 'opencvv-python',
        version: '0.0.1',
        resolvedArtifactSHA256: artifactSha,
      },
      registryAttestation: {
        kind: 'AttestedPackage',
        canonicalPackageName: 'opencvv-python',
        exists: true,
        packageAgeDays: 4,
        publisherVerified: false,
        weeklyDownloads: 12,
        nearestPopularPackage: 'opencv-python',
      },
      lockfilePin: {
        ecosystem: 'pypi',
        canonicalPackageName: 'opencvv-python',
        version: '0.0.1',
        pinnedArtifactSHA256: artifactSha,
        sbomEntrySHA256: sbomSha,
      },
    });
    expect(report.verdict).toBe('QUARANTINE_DEPENDENCY');
    expect(report.violations.some(v => v.rule === 'DE-DEP-SLOPSQUAT-AGE')).toBe(true);
  });

  test('blocks arXiv:2610.09264 rule-file dependency hallucination injection (DE-DEP-RULEFILE-INJECT)', () => {
    const base = makeCleanDepInput();
    const report = auditSlopsquattingDependencySync({
      ...base,
      approvedAllowlist: [],
      proposal: {
        ...base.proposal,
        sourceKind: 'rule-file-instruction',
        ruleFilePath: '.cursorrules',
      },
    });
    expect(report.verdict).toBe('QUARANTINE_DEPENDENCY');
    expect(report.violations.some(v => v.rule === 'DE-DEP-RULEFILE-INJECT')).toBe(true);
  });

  test('blocks unpinned or hash-drifted lockfile/SBOM autonomous install (DE-DEP-LOCKFILE-PIN)', () => {
    const base = makeCleanDepInput();
    const report = auditSlopsquattingDependencySync({
      ...base,
      lockfilePin: {
        ...base.lockfilePin!,
        pinnedArtifactSHA256: 'f'.repeat(64),
      },
    });
    expect(report.verdict).toBe('QUARANTINE_DEPENDENCY');
    expect(report.violations.some(v => v.rule === 'DE-DEP-LOCKFILE-PIN')).toBe(true);
  });
});
