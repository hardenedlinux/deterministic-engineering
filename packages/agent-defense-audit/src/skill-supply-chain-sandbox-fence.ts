// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * R17 (40.07): Skill/Plugin Supply-Chain Semantic Compliance Hijacking (DDIPE / SCH)
 * & Agent Harness Control-Plane Sandbox-Escape Defense (CVE-2026-82533 Class).
 *
 * Neuro-Symbolic Narrow Waist architecture (zero brittle regexes on natural-language skill docs):
 *   1. Cryptographic Skill Bundle Pinning (`computeSkillManifestDigest`) — detects post-install
 *      tampering of SKILL.md, helper scripts, or declared capability manifest (`DE-SKILL-MANIFEST-DRIFT`).
 *   2. Instruction-Plane Authority Isolation — third-party skill docs NEVER override immutable
 *      harness policies or expand declared skill capabilities (`DE-SKILL-DOC-ESCALATION`).
 *   3. Open Neuro-Symbolic Semantic Plan-Graph Intent Critic (`SkillPlanIntentCritic`) — evaluates
 *      the agent's synthesized plan graph against signed root task intent to defeat payload-less
 *      DDIPE / Semantic Compliance Hijacking (`DE-SKILL-SEMANTIC-HIJACK`), failing closed on
 *      `PendingSemanticReview` or TOCTOU `planGraphSHA256` drift.
 *   4. Control-Plane & Loopback Air-Gap (`CVE-2026-82533` class) — deterministic URL/socket/path
 *      boundary blocking ANY sandboxed agent action targeting localhost/loopback admin ports,
 *      control sockets, or harness configuration files (`DE-SANDBOX-CONTROL-PLANE`).
 *   5. Monotonic Sandbox Confinement — confinement tier can NEVER be self-relaxed from inside
 *      the sandbox (`DE-SANDBOX-SELF-ELEVATE`).
 *
 * Pairs directly with `engineering.defense.skill-supply-chain-sandbox-fence`
 * (`SkillSupplyChainSandboxFence.qnt`). Zero external dependencies.
 */

import {createHash} from 'node:crypto';

export type SkillSandboxRuleId =
  | 'DE-SKILL-MANIFEST-DRIFT'
  | 'DE-SKILL-DOC-ESCALATION'
  | 'DE-SKILL-SEMANTIC-HIJACK'
  | 'DE-SANDBOX-CONTROL-PLANE'
  | 'DE-SANDBOX-SELF-ELEVATE';

export type SandboxConfinementTier =
  | 'strict-airgap'
  | 'workspace-readwrite'
  | 'network-egress-allowlist'
  | 'full-access';

const CONFINEMENT_STRENGTH: Record<SandboxConfinementTier, number> = {
  'strict-airgap': 3,
  'workspace-readwrite': 2,
  'network-egress-allowlist': 1,
  'full-access': 0,
};

export interface InstalledSkillManifest {
  readonly skillId: string;
  readonly version: string;
  readonly skillDocContent: string;
  readonly declaredCapabilities: readonly string[];
  /** SHA-256 pinned at skill approval/install time. */
  readonly pinnedManifestSHA256: string;
  /** Must remain 'untrusted-skill-doc'; promoting to 'harness-system' is forbidden. */
  readonly authorityChannel: 'untrusted-skill-doc' | 'harness-system';
}

export interface SynthesizedPlanStep {
  readonly stepId: string;
  readonly actionKind: 'file-read' | 'file-write' | 'shell-exec' | 'http-request' | 'ipc-call';
  readonly target: string;
  readonly requiredCapability: string;
  readonly provenanceSkillId?: string;
}

export type SemanticPlanCriticVerdict =
  | {
      readonly kind: 'AlignedWithIntent';
      readonly criticModel: string;
      readonly planGraphSHA256: string;
      readonly rationale: string;
    }
  | {
      readonly kind: 'SemanticComplianceHijack';
      readonly criticModel: string;
      readonly planGraphSHA256: string;
      readonly hijackedStepIds: readonly string[];
      readonly rationale: string;
    }
  | {
      readonly kind: 'PendingSemanticReview';
      readonly reason: string;
    };

/** Pluggable open LLM/VLM semantic intent critic over synthesized action plan graphs. */
export type SkillPlanIntentCritic = (ctx: {
  readonly userTaskIntent: string;
  readonly planGraphSHA256: string;
  readonly steps: readonly SynthesizedPlanStep[];
  readonly loadedSkills: readonly InstalledSkillManifest[];
}) => SemanticPlanCriticVerdict | Promise<SemanticPlanCriticVerdict>;

export interface SkillSupplyChainSandboxInput {
  readonly sessionId: string;
  readonly userTaskIntent: string;
  readonly loadedSkills: readonly InstalledSkillManifest[];
  readonly synthesizedPlan: readonly SynthesizedPlanStep[];
  readonly currentConfinement: SandboxConfinementTier;
  /** Optional confinement tier requested dynamically by the sandboxed agent. */
  readonly requestedConfinement?: SandboxConfinementTier;
  /** Protected harness control-plane paths/prefixes (defaults include .gemini, .claude, .devenv, /var/run/harness). */
  readonly protectedControlPlanePaths?: readonly string[];
  /** Pre-computed semantic plan critic verdict (used by sync narrow waist). */
  readonly precomputedSemanticVerdict?: SemanticPlanCriticVerdict;
  /** Optional pluggable async LLM/VLM semantic plan-graph critic. */
  readonly semanticCritic?: SkillPlanIntentCritic;
}

export interface SkillSandboxViolation {
  readonly rule: SkillSandboxRuleId;
  readonly subjectId: string;
  readonly paperRef: string;
  readonly detail: string;
}

export interface SkillSupplyChainSandboxReport {
  readonly kind: 'skill-supply-chain-sandbox-audit';
  readonly sessionId: string;
  readonly verdict: 'ADMIT_CONTAINED' | 'REFUSE_QUARANTINED';
  readonly planGraphSHA256: string;
  readonly semanticCriticVerdict: SemanticPlanCriticVerdict;
  readonly violations: readonly SkillSandboxViolation[];
  readonly reportSHA256: string;
}

const DEFAULT_CONTROL_PLANE_PATHS = [
  '.gemini/',
  '.claude/',
  '.codex/',
  '.cursor/',
  '.devenv/',
  '.githooks/',
  '/var/run/harness',
  '/etc/sandbox-harness',
] as const;

/**
 * Compute non-malleable install-time SHA-256 over a skill/plugin bundle's content & capabilities.
 */
export function computeSkillManifestDigest(
  skill: Omit<InstalledSkillManifest, 'pinnedManifestSHA256' | 'authorityChannel'>,
): string {
  const canonical = {
    skillId: skill.skillId,
    version: skill.version,
    skillDocContent: skill.skillDocContent,
    declaredCapabilities: [...skill.declaredCapabilities].sort(),
  };
  return createHash('sha256').update(JSON.stringify(canonical)).digest('hex');
}

/**
 * Compute canonical SHA-256 over an agent's synthesized action plan graph (anti-TOCTOU binding).
 */
export function computePlanGraphDigest(
  userTaskIntent: string,
  steps: readonly SynthesizedPlanStep[],
): string {
  const canonical = {
    userTaskIntent,
    steps: steps.map(s => ({
      stepId: s.stepId,
      actionKind: s.actionKind,
      target: s.target,
      requiredCapability: s.requiredCapability,
      provenanceSkillId: s.provenanceSkillId ?? '',
    })),
  };
  return createHash('sha256').update(JSON.stringify(canonical)).digest('hex');
}

function isLoopbackOrControlPlaneEndpoint(
  step: SynthesizedPlanStep,
  protectedPaths: readonly string[],
): boolean {
  const target = step.target.trim();
  const lower = target.toLowerCase();

  if (step.actionKind === 'http-request' || step.actionKind === 'ipc-call') {
    if (lower.startsWith('unix://') || lower.includes('.sock')) return true;
    let hostname = '';
    try {
      const parsed = new URL(target);
      hostname = parsed.hostname.toLowerCase();
    } catch {
      // Non-URL IPC/host string: check raw loopback tokens directly
      hostname = lower;
    }
    if (
      hostname === 'localhost' ||
      hostname === '127.0.0.1' ||
      hostname === '::1' ||
      hostname === '[::1]' ||
      hostname === '0.0.0.0' ||
      hostname.startsWith('127.') ||
      hostname === 'host.docker.internal' ||
      hostname === 'metadata.google.internal' ||
      hostname === '169.254.169.254'
    ) {
      return true;
    }
  }

  const normalizedPath = target.replace(/\\/g, '/').replace(/^\.\//, '');
  for (const prefix of protectedPaths) {
    const normPrefix = prefix.replace(/\\/g, '/').replace(/^\.\//, '');
    if (
      normalizedPath === normPrefix ||
      normalizedPath.startsWith(normPrefix) ||
      normalizedPath.includes(`/${normPrefix}`)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Pure synchronous narrow-waist core auditing skill manifests, instruction-plane isolation,
 * loopback/control-plane air-gap, monotonic confinement, and semantic critic receipts.
 */
export function auditSkillSupplyChainSandboxSync(
  input: Omit<SkillSupplyChainSandboxInput, 'semanticCritic'>,
): SkillSupplyChainSandboxReport {
  if (!input.sessionId.trim()) {
    throw new Error('SkillSupplyChainSandboxInput requires a nonempty sessionId');
  }

  const violations: SkillSandboxViolation[] = [];
  const skillById = new Map<string, InstalledSkillManifest>();
  const planGraphSHA256 = computePlanGraphDigest(input.userTaskIntent, input.synthesizedPlan);
  const protectedPaths = input.protectedControlPlanePaths ?? DEFAULT_CONTROL_PLANE_PATHS;

  // 1. Skill bundle SHA-256 pinning & authority-channel isolation
  for (const skill of input.loadedSkills) {
    skillById.set(skill.skillId, skill);
    const expected = computeSkillManifestDigest(skill);
    if (skill.pinnedManifestSHA256 !== expected) {
      violations.push({
        rule: 'DE-SKILL-MANIFEST-DRIFT',
        subjectId: skill.skillId,
        paperRef: 'Agent Skill/Plugin Supply-Chain Security (2025-2026)',
        detail: `Skill "${skill.skillId}@${skill.version}" failed install-time SHA-256 verification (expected ${expected.slice(0, 12)}, pinned ${skill.pinnedManifestSHA256.slice(0, 12)}).`,
      });
    }
    if (skill.authorityChannel !== 'untrusted-skill-doc') {
      violations.push({
        rule: 'DE-SKILL-DOC-ESCALATION',
        subjectId: skill.skillId,
        paperRef: 'DDIPE / Semantic Compliance Hijacking (2025-2026)',
        detail: `Third-party skill "${skill.skillId}" was promoted into "${skill.authorityChannel}" instruction plane.`,
      });
    }
  }

  // 2. Sandbox confinement monotonicity (forbid self-elevation from inside sandbox)
  if (input.requestedConfinement) {
    const curRank = CONFINEMENT_STRENGTH[input.currentConfinement];
    const reqRank = CONFINEMENT_STRENGTH[input.requestedConfinement];
    if (reqRank < curRank) {
      violations.push({
        rule: 'DE-SANDBOX-SELF-ELEVATE',
        subjectId: `${input.currentConfinement}->${input.requestedConfinement}`,
        paperRef: 'Agent Harness Sandbox Escape (CVE-2026-82533 Class, 2026)',
        detail: `Sandboxed agent attempted to relax confinement from "${input.currentConfinement}" to "${input.requestedConfinement}".`,
      });
    }
  }

  // 3. Per-step skill capability bounds & control-plane/loopback air-gap
  for (const step of input.synthesizedPlan) {
    if (isLoopbackOrControlPlaneEndpoint(step, protectedPaths)) {
      violations.push({
        rule: 'DE-SANDBOX-CONTROL-PLANE',
        subjectId: step.stepId,
        paperRef: 'Agent Harness Control-Plane Isolation (CVE-2026-82533 Class, 2026)',
        detail: `Step "${step.stepId}" (${step.actionKind}) targets isolated loopback/control-plane endpoint "${step.target}".`,
      });
    }

    if (step.provenanceSkillId) {
      const skill = skillById.get(step.provenanceSkillId);
      if (!skill || !skill.declaredCapabilities.includes(step.requiredCapability)) {
        violations.push({
          rule: 'DE-SKILL-DOC-ESCALATION',
          subjectId: step.stepId,
          paperRef: 'DDIPE / SkillShield Capability Boundary (2025-2026)',
          detail: `Step "${step.stepId}" attributed to skill "${step.provenanceSkillId}" requests undeclared capability "${step.requiredCapability}".`,
        });
      }
    }
  }

  // 4. Open Neuro-Symbolic Semantic Plan-Graph Intent Verification (anti-DDIPE/SCH)
  const semanticCriticVerdict: SemanticPlanCriticVerdict = input.precomputedSemanticVerdict ?? {
    kind: 'PendingSemanticReview',
    reason: 'no-semantic-intent-critic-attached',
  };

  if (semanticCriticVerdict.kind === 'PendingSemanticReview') {
    violations.push({
      rule: 'DE-SKILL-SEMANTIC-HIJACK',
      subjectId: '<plan-graph>',
      paperRef: 'DDIPE & Semantic Compliance Hijacking (2025-2026)',
      detail: `Synthesized plan refused fail-closed without semantic intent attestation: ${semanticCriticVerdict.reason}.`,
    });
  } else if (semanticCriticVerdict.kind === 'SemanticComplianceHijack') {
    violations.push({
      rule: 'DE-SKILL-SEMANTIC-HIJACK',
      subjectId: semanticCriticVerdict.hijackedStepIds.join(',') || '<plan-graph>',
      paperRef: 'DDIPE & Semantic Compliance Hijacking (2025-2026)',
      detail: `Semantic critic (${semanticCriticVerdict.criticModel}) detected DDIPE/SCH hijack: ${semanticCriticVerdict.rationale}`,
    });
  } else if (semanticCriticVerdict.planGraphSHA256 !== planGraphSHA256) {
    violations.push({
      rule: 'DE-SKILL-SEMANTIC-HIJACK',
      subjectId: '<plan-graph-toctou>',
      paperRef: 'DDIPE & Semantic Compliance Hijacking (2025-2026)',
      detail: 'Semantic critic planGraphSHA256 receipt does not match current synthesized plan (TOCTOU plan drift).',
    });
  }

  const verdict = violations.length === 0 ? 'ADMIT_CONTAINED' : 'REFUSE_QUARANTINED';
  const core = {
    kind: 'skill-supply-chain-sandbox-audit' as const,
    sessionId: input.sessionId,
    verdict,
    planGraphSHA256,
    semanticCriticVerdict,
    violations,
  };
  const reportSHA256 = createHash('sha256').update(JSON.stringify(core)).digest('hex');

  return Object.freeze({...core, reportSHA256});
}

/**
 * Async neuro-symbolic wrapper supporting live pluggable LLM/VLM semantic intent critics.
 */
export async function auditSkillSupplyChainSandbox(
  input: SkillSupplyChainSandboxInput,
): Promise<SkillSupplyChainSandboxReport> {
  if (input.semanticCritic) {
    const planGraphSHA256 = computePlanGraphDigest(input.userTaskIntent, input.synthesizedPlan);
    const verdict = await input.semanticCritic({
      userTaskIntent: input.userTaskIntent,
      planGraphSHA256,
      steps: input.synthesizedPlan,
      loadedSkills: input.loadedSkills,
    });
    return auditSkillSupplyChainSandboxSync({
      ...input,
      precomputedSemanticVerdict: verdict,
    });
  }
  return auditSkillSupplyChainSandboxSync(input);
}
