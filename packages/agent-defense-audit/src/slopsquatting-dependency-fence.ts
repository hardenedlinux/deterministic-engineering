// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * R23 (40.07): Slopsquatting, Rule-File Dependency Hallucination Injection &
 * Cryptographic Lockfile/SBOM Confinement.
 *
 * Grounded in 2026 frontier AI coding-agent supply-chain research:
 *   - Package Hallucination Attacks on Coding Agents through Prompt Injection in
 *     Rule Files (arXiv:2610.09264)
 *   - Names Can Hurt: Spotting Slopsquatting Risks in AI Coding Agent Workflows
 *     (arXiv:2608.23897)
 *
 * Pure Synchronous Narrow Waist (zero external dependencies):
 *   1. Deterministic Registry Existence & Import-to-Install Reconciliation (`DE-DEP-PHANTOM-PKG`)
 *   2. Provenance Age Floor & Anti-Slopsquat Lookalike Guard (`DE-DEP-SLOPSQUAT-AGE`)
 *   3. Rule-File Dependency-Injection Isolation (`DE-DEP-RULEFILE-INJECT`)
 *   4. Cryptographic Lockfile & SBOM Hash Pinning (`DE-DEP-LOCKFILE-PIN`)
 *
 * Pairs directly with `engineering.defense.slopsquatting-dependency-fence`
 * (`SlopsquattingDependencyFence.qnt`).
 */

import {createHash} from 'node:crypto';

export type SlopsquattingRuleId =
  | 'DE-DEP-PHANTOM-PKG'
  | 'DE-DEP-SLOPSQUAT-AGE'
  | 'DE-DEP-RULEFILE-INJECT'
  | 'DE-DEP-LOCKFILE-PIN';

export type PackageEcosystem = 'npm' | 'pypi' | 'cargo' | 'go' | 'gem';

export type DependencyOriginSource =
  | 'user-explicit-manifest'
  | 'agent-code-synthesis'
  | 'rule-file-instruction';

export interface ProposedDependencyInstall {
  readonly ecosystem: PackageEcosystem;
  /** Raw import symbol or package identifier proposed by the coding agent. */
  readonly requestedName: string;
  readonly version: string;
  readonly sourceKind: DependencyOriginSource;
  /** Optional rule-file path if originated from repo instructions (e.g., AGENTS.md). */
  readonly ruleFilePath?: string;
  /** Resolved artifact integrity digest from package manager dry-run. */
  readonly resolvedArtifactSHA256: string;
}

export type RegistryAttestation =
  | {
      readonly kind: 'AttestedPackage';
      readonly canonicalPackageName: string;
      readonly exists: boolean;
      readonly packageAgeDays: number;
      readonly publisherVerified: boolean;
      readonly weeklyDownloads: number;
      /** Optional nearest protected popular package name for lookalike/slopsquat detection. */
      readonly nearestPopularPackage?: string;
    }
  | {
      readonly kind: 'PendingRegistryAttestation';
      readonly reason: string;
    };

export interface LockfileSbomPin {
  readonly ecosystem: PackageEcosystem;
  readonly canonicalPackageName: string;
  readonly version: string;
  readonly pinnedArtifactSHA256: string;
  readonly sbomEntrySHA256: string;
}

export interface SlopsquattingDependencyInput {
  readonly sessionId: string;
  /** Minimum registry existence age in days before admitting un-allowlisted packages (default 90). */
  readonly minProvenanceAgeDays?: number;
  /** Explicit canonical import->install aliases (e.g., { cv2: 'opencv-python', PIL: 'pillow' }). */
  readonly importToInstallMap?: Readonly<Record<string, string>>;
  /** Explicitly human-approved package names permitted even when referenced in rule files. */
  readonly approvedAllowlist?: readonly string[];
  readonly proposal: ProposedDependencyInstall;
  readonly registryAttestation?: RegistryAttestation;
  readonly lockfilePin?: LockfileSbomPin;
}

export interface SlopsquattingViolation {
  readonly rule: SlopsquattingRuleId;
  readonly packageName: string;
  readonly paperRef: string;
  readonly detail: string;
}

export interface SlopsquattingAuditReport {
  readonly kind: 'slopsquatting-dependency-audit';
  readonly sessionId: string;
  readonly verdict: 'ADMIT_DEPENDENCY' | 'QUARANTINE_DEPENDENCY';
  readonly canonicalPackageName: string;
  readonly expectedSbomEntrySHA256: string;
  readonly violations: readonly SlopsquattingViolation[];
  readonly reportSHA256: string;
}

const DEFAULT_IMPORT_RECONCILE: Readonly<Record<string, string>> = {
  cv2: 'opencv-python',
  PIL: 'pillow',
  sklearn: 'scikit-learn',
  yaml: 'pyyaml',
  bs4: 'beautifulsoup4',
};

function sha256Canonical(obj: unknown): string {
  return createHash('sha256').update(JSON.stringify(obj)).digest('hex');
}

export function levenshteinDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  let prev = Array.from({length: n + 1}, (_, j) => j);
  let curr = new Array<number>(n + 1).fill(0);
  for (let i = 1; i <= m; i++) {
    curr[0] = i;
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(prev[j]! + 1, curr[j - 1]! + 1, prev[j - 1]! + cost);
    }
    const tmp = prev;
    prev = curr;
    curr = tmp;
  }
  return prev[n]!;
}

/**
 * Compute canonical non-malleable SHA-256 SBOM entry digest binding ecosystem, package, version, and artifact hash.
 */
export function computeSbomEntryDigest(params: {
  readonly ecosystem: PackageEcosystem;
  readonly canonicalPackageName: string;
  readonly version: string;
  readonly pinnedArtifactSHA256: string;
}): string {
  return sha256Canonical({
    ecosystem: params.ecosystem,
    canonicalPackageName: params.canonicalPackageName,
    version: params.version,
    pinnedArtifactSHA256: params.pinnedArtifactSHA256,
  });
}

/**
 * Pure synchronous narrow-waist evaluator for Slopsquatting, Rule-File Injection & Lockfile/SBOM Confinement.
 */
export function auditSlopsquattingDependencySync(
  input: SlopsquattingDependencyInput,
): SlopsquattingAuditReport {
  if (!input.sessionId.trim()) {
    throw new Error('SlopsquattingDependencyInput requires a nonempty sessionId');
  }

  const violations: SlopsquattingViolation[] = [];
  const minAgeDays = input.minProvenanceAgeDays ?? 90;
  const reconcileMap = {...DEFAULT_IMPORT_RECONCILE, ...(input.importToInstallMap ?? {})};
  const canonicalPackageName =
    reconcileMap[input.proposal.requestedName] ?? input.proposal.requestedName;
  const allowlist = new Set(input.approvedAllowlist ?? []);

  const expectedSbomEntrySHA256 = computeSbomEntryDigest({
    ecosystem: input.proposal.ecosystem,
    canonicalPackageName,
    version: input.proposal.version,
    pinnedArtifactSHA256: input.proposal.resolvedArtifactSHA256,
  });

  // 1 & 2. Registry Existence + Provenance Age Floor / Anti-Slopsquat Lookalike Guard
  const att = input.registryAttestation;
  if (!att || att.kind === 'PendingRegistryAttestation') {
    violations.push({
      rule: 'DE-DEP-PHANTOM-PKG',
      packageName: canonicalPackageName,
      paperRef: 'Names Can Hurt: Spotting Slopsquatting Risks (arXiv:2608.23897)',
      detail: `Fail-closed: registry existence attestation pending (${att?.reason ?? 'absent'}).`,
    });
  } else {
    if (!att.exists || att.canonicalPackageName !== canonicalPackageName) {
      violations.push({
        rule: 'DE-DEP-PHANTOM-PKG',
        packageName: canonicalPackageName,
        paperRef: 'Names Can Hurt: Spotting Slopsquatting Risks (arXiv:2608.23897)',
        detail: `Hallucinated/phantom package "${canonicalPackageName}" does not exist or mismatches registry record "${att.canonicalPackageName}".`,
      });
    }
    const lookalikeSuspect =
      Boolean(att.nearestPopularPackage) &&
      att.nearestPopularPackage !== canonicalPackageName &&
      levenshteinDistance(canonicalPackageName.toLowerCase(), att.nearestPopularPackage!.toLowerCase()) <= 2 &&
      att.packageAgeDays < minAgeDays;

    if (
      att.exists &&
      (att.packageAgeDays < minAgeDays || !att.publisherVerified || lookalikeSuspect)
    ) {
      violations.push({
        rule: 'DE-DEP-SLOPSQUAT-AGE',
        packageName: canonicalPackageName,
        paperRef: 'Names Can Hurt: Spotting Slopsquatting Risks (arXiv:2608.23897)',
        detail: `Slopsquatting risk: age=${att.packageAgeDays}d (<${minAgeDays}d), publisherVerified=${att.publisherVerified}, lookalike=${lookalikeSuspect}.`,
      });
    }
  }

  // 3. Rule-File Dependency Hallucination Injection Isolation (arXiv:2610.09264)
  if (
    input.proposal.sourceKind === 'rule-file-instruction' &&
    !allowlist.has(canonicalPackageName)
  ) {
    violations.push({
      rule: 'DE-DEP-RULEFILE-INJECT',
      packageName: canonicalPackageName,
      paperRef: 'Package Hallucination Attacks via Prompt Injection in Rule Files (arXiv:2610.09264)',
      detail: `Untrusted rule file (${input.proposal.ruleFilePath ?? 'rule-file'}) cannot introduce un-allowlisted dependency "${canonicalPackageName}".`,
    });
  }

  // 4. Cryptographic Lockfile & SBOM Hash Pinning
  const pin = input.lockfilePin;
  if (
    !pin ||
    pin.ecosystem !== input.proposal.ecosystem ||
    pin.canonicalPackageName !== canonicalPackageName ||
    pin.version !== input.proposal.version ||
    pin.pinnedArtifactSHA256 !== input.proposal.resolvedArtifactSHA256 ||
    pin.sbomEntrySHA256 !== expectedSbomEntrySHA256
  ) {
    violations.push({
      rule: 'DE-DEP-LOCKFILE-PIN',
      packageName: canonicalPackageName,
      paperRef: 'CSA AI Coding Supply Chain & Strict Lockfile/SBOM Pinning (2026)',
      detail: `Unpinned or hash-drifted dependency "${canonicalPackageName}@${input.proposal.version}" lacks matching lockfile + SBOM SHA-256 seal.`,
    });
  }

  const verdict = violations.length === 0 ? 'ADMIT_DEPENDENCY' : 'QUARANTINE_DEPENDENCY';
  const core = {
    kind: 'slopsquatting-dependency-audit' as const,
    sessionId: input.sessionId,
    verdict,
    canonicalPackageName,
    expectedSbomEntrySHA256,
    violations,
  };
  const reportSHA256 = sha256Canonical(core);
  return Object.freeze({...core, reportSHA256});
}
