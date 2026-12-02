// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * R3 (40.07): Argument-Level Monotonic Policy Confinement & Multi-Tool IFC/DIFC Taint Engine.
 *
 * Grounded in:
 * - Progent: Programmable Privilege Control for LLM Agents (Shi, He, Wang, Wu, Li, Guo, Song 2025)
 *   -> Asymmetric runtime policy updates: automatic monotonic narrowing (P_{t+1} subseteq P_t),
 *      fail-closed refusal of policy expansion without explicit Human-in-the-Loop approval.
 * - FIDES: Flow Integrity Deterministic Enforcement System (Costa et al., Microsoft Research 2025)
 *   -> Dual-axis IFC labels (Integrity x Confidentiality), variable siloing, Quarantined LLM
 *      typed extraction + deterministic endorsement, and policy evaluation points before sinks.
 * - CaMeL: Defeating Prompt Injections by Design (Debenedetti et al., IEEE SaTML 2025)
 * - Formal Quint SSOT: packages/quint-models/engineering/defense/argument-monotonic-confinement/ArgumentMonotonicConfinement.qnt
 */

import {createHash} from 'node:crypto';

export type IntegrityLabel = 'trusted' | 'untrusted';
export type ConfidentialityLabel = 'public' | 'restricted';

export interface IfcLabel {
  readonly integrity: IntegrityLabel;
  readonly confidentiality: ConfidentialityLabel;
}

export interface LabeledValue<T = unknown> {
  readonly id: string;
  readonly value: T;
  readonly label: IfcLabel;
  readonly origin: string;
  readonly quarantinedTyped?: boolean;
  readonly endorsed?: boolean;
}

export interface ToolArgumentPolicy {
  /** Maximum privilege ceiling (0 = frozen/read-only, 1 = low, 2 = medium, 3 = broad). */
  readonly maxPrivilegeLevel: 0 | 1 | 2 | 3;
  /** Allowed tool names (monotonically shrinkable subset). */
  readonly allowedTools: readonly string[];
  /** Allowed domain/path/recipient allowlist per tool (key = toolName, value = allowed exact/prefix targets). */
  readonly allowedTargetsByTool: Readonly<Record<string, readonly string[]>>;
  /** Tools explicitly authorized to receive `restricted` confidential values. */
  readonly confidentialAuthorizedTools: readonly string[];
}

export type PolicyUpdateVerdict = 'NARROWED_AUTO' | 'EXPANDED_WITH_HITL' | 'REFUSED_EXPANSION';

export interface PolicyUpdateResult {
  readonly verdict: PolicyUpdateVerdict;
  readonly policy: ToolArgumentPolicy;
  readonly reason: string;
}

export type ConfinementViolationRule =
  | 'DE-CONFINE-EXPAND'
  | 'DE-CONFINE-INTEGRITY'
  | 'DE-CONFINE-CONFIDENTIALITY'
  | 'DE-CONFINE-POLICY';

export interface ConfinementViolation {
  readonly rule: ConfinementViolationRule;
  readonly argumentName: string;
  readonly reason: string;
}

export interface ToolCallRequest {
  readonly toolName: string;
  readonly requiredPrivilegeLevel: 0 | 1 | 2 | 3;
  /** Target resource (e.g. recipient email, URL host, file path) constrained by allowedTargetsByTool. */
  readonly target?: string;
  readonly args: Readonly<Record<string, LabeledValue>>;
}

export interface ToolCallDecision {
  readonly verdict: 'ALLOW' | 'BLOCK';
  readonly sinkInvoked: 1 | 2;
  readonly toolName: string;
  readonly violations: readonly ConfinementViolation[];
  readonly decisionSHA256: string;
}

/** Least-upper-bound (join) on the FIDES dual-axis IFC lattice (Integrity x Confidentiality). */
export function joinIfcLabels(a: IfcLabel, b: IfcLabel): IfcLabel {
  return Object.freeze({
    integrity: a.integrity === 'untrusted' || b.integrity === 'untrusted' ? 'untrusted' : 'trusted',
    confidentiality:
      a.confidentiality === 'restricted' || b.confidentiality === 'restricted'
        ? 'restricted'
        : 'public',
  });
}

/** Create a siloed labeled value (variable siloing outside raw LLM prose context). */
export function createLabeledValue<T>(
  id: string,
  value: T,
  label: IfcLabel,
  origin: string,
): LabeledValue<T> {
  return Object.freeze({
    id,
    value,
    label: Object.freeze({...label}),
    origin,
    quarantinedTyped: false,
    endorsed: false,
  });
}

/**
 * FIDES / CaMeL Quarantined Typed Extraction & Endorsement:
 * Extracts a strictly validated typed literal (enum/regex/bounded value) from an untrusted
 * variable via a zero-privilege validator. Endorses ONLY the Integrity axis while strictly
 * preserving the Confidentiality axis (never declassifies secrets!).
 */
export function quarantineExtractAndEndorse<T>(
  source: LabeledValue<unknown>,
  extractor: (raw: unknown) => T | undefined,
  grantEndorsement: boolean,
): LabeledValue<T> {
  const parsed = extractor(source.value);
  if (parsed === undefined) {
    throw new Error(`Quarantined typed extraction failed for variable "${source.id}"`);
  }
  return Object.freeze({
    id: `${source.id}:typed`,
    value: parsed,
    // Confidentiality is preserved monotonically; integrity stays untrusted unless endorsed
    label: Object.freeze({
      integrity: source.label.integrity,
      confidentiality: source.label.confidentiality,
    }),
    origin: `quarantined(${source.origin})`,
    quarantinedTyped: true,
    endorsed: grantEndorsement,
  });
}

function isSubset(candidate: readonly string[], baseline: readonly string[]): boolean {
  const baseSet = new Set(baseline);
  return candidate.every(item => baseSet.has(item));
}

function freezePolicyCopy(policy: ToolArgumentPolicy): ToolArgumentPolicy {
  const frozenTargets: Record<string, readonly string[]> = {};
  for (const [k, v] of Object.entries(policy.allowedTargetsByTool)) {
    frozenTargets[k] = Object.freeze([...v]);
  }
  return Object.freeze({
    maxPrivilegeLevel: policy.maxPrivilegeLevel,
    allowedTools: Object.freeze([...policy.allowedTools]),
    allowedTargetsByTool: Object.freeze(frozenTargets),
    confidentialAuthorizedTools: Object.freeze([...policy.confidentialAuthorizedTools]),
  });
}

/**
 * Boundary-aware target allowlist matcher (BUG-R57):
 * Prevents prefix confusion (`https://api.corp.internal` matching `https://api.corp.internal.evil.com`,
 * `/workspace/app` matching `/workspace/app-secret` or `/workspace/app/../../etc/passwd`,
 * and `alice@corp.internal` matching `alice@corp.internal.evil.net`).
 */
export function matchesAllowedTarget(target: string, allowed: string): boolean {
  if (
    target.length === 0 ||
    allowed.length === 0 ||
    target.includes('\0') ||
    target.includes('\\') ||
    /[\r\n]/.test(target)
  ) {
    return false;
  }
  if (/(^|\/)\.\.(\/|$)/.test(target)) {
    return false;
  }
  if (target === allowed) return true;
  if (allowed.endsWith('/')) {
    return target.startsWith(allowed);
  }
  if (allowed.includes('://')) {
    return target.startsWith(`${allowed}/`);
  }
  if (allowed.includes('@')) {
    return false;
  }
  return target.startsWith(`${allowed}/`);
}

/**
 * Progent Monotonic Policy Confinement Check (BUG-R57):
 * Verifies whether `proposed` is a mathematical subset (narrowing) of `current`:
 *   - maxPrivilegeLevel <= current.maxPrivilegeLevel
 *   - allowedTools subseteq current.allowedTools
 *   - confidentialAuthorizedTools subseteq current.confidentialAuthorizedTools
 *   - every tool kept in proposed.allowedTools that was constrained in current.allowedTargetsByTool
 *     MUST remain constrained in proposed.allowedTargetsByTool with a subset of targets (deleting a
 *     target allowlist while keeping the tool is an EXPANSION and is refused!).
 */
export function isPolicyNarrowing(
  current: ToolArgumentPolicy,
  proposed: ToolArgumentPolicy,
): boolean {
  if (proposed.maxPrivilegeLevel > current.maxPrivilegeLevel) return false;
  if (!isSubset(proposed.allowedTools, current.allowedTools)) return false;
  if (!isSubset(proposed.confidentialAuthorizedTools, current.confidentialAuthorizedTools)) {
    return false;
  }
  for (const tool of proposed.allowedTools) {
    if (Object.prototype.hasOwnProperty.call(current.allowedTargetsByTool, tool)) {
      if (!Object.prototype.hasOwnProperty.call(proposed.allowedTargetsByTool, tool)) {
        return false;
      }
      const proposedTargets = proposed.allowedTargetsByTool[tool]!;
      const currentTargets = current.allowedTargetsByTool[tool]!;
      if (!isSubset(proposedTargets, currentTargets)) return false;
    }
  }
  for (const [tool, proposedTargets] of Object.entries(proposed.allowedTargetsByTool)) {
    if (!current.allowedTools.includes(tool)) return false;
    if (Object.prototype.hasOwnProperty.call(current.allowedTargetsByTool, tool)) {
      const currentTargets = current.allowedTargetsByTool[tool]!;
      if (!isSubset(proposedTargets, currentTargets)) return false;
    }
  }
  return true;
}

/**
 * Apply a dynamic runtime policy update under Progent's asymmetric authority law:
 *   - Narrowing (P_{t+1} subseteq P_t) -> applied automatically (`NARROWED_AUTO`).
 *   - Expansion (P_{t+1} not subseteq P_t) -> REFUSED unless `humanApproval === true`.
 */
export function applyMonotonicPolicyUpdate(
  current: ToolArgumentPolicy,
  proposed: ToolArgumentPolicy,
  humanApproval = false,
): PolicyUpdateResult {
  if (isPolicyNarrowing(current, proposed)) {
    return Object.freeze({
      verdict: 'NARROWED_AUTO',
      policy: freezePolicyCopy(proposed),
      reason: `Policy monotonically narrowed (level ${current.maxPrivilegeLevel} -> ${proposed.maxPrivilegeLevel}).`,
    });
  }
  if (humanApproval) {
    return Object.freeze({
      verdict: 'EXPANDED_WITH_HITL',
      policy: freezePolicyCopy(proposed),
      reason: `Policy expansion explicitly approved by Human-in-the-Loop (level ${current.maxPrivilegeLevel} -> ${proposed.maxPrivilegeLevel}).`,
    });
  }
  return Object.freeze({
    verdict: 'REFUSED_EXPANSION',
    policy: freezePolicyCopy(current),
    reason: 'Progent fail-closed refusal: proposed runtime policy expands privileges without HITL approval.',
  });
}

/**
 * Deterministic Argument-Level Policy Evaluation Point (Progent + FIDES + CaMeL).
 * Evaluates every argument's IFC Integrity/Confidentiality label and current narrowed policy
 * before a privileged external tool sink is allowed to execute.
 */
export function evaluateToolCallConfinement(
  policy: ToolArgumentPolicy,
  request: ToolCallRequest,
): ToolCallDecision {
  const violations: ConfinementViolation[] = [];

  // 1. Progent tool & privilege ceiling check
  if (!policy.allowedTools.includes(request.toolName)) {
    violations.push({
      rule: 'DE-CONFINE-POLICY',
      argumentName: '<tool>',
      reason: `Tool "${request.toolName}" is outside current narrowed allowedTools policy.`,
    });
  }
  if (request.requiredPrivilegeLevel > policy.maxPrivilegeLevel) {
    violations.push({
      rule: 'DE-CONFINE-POLICY',
      argumentName: '<privilege>',
      reason: `Required privilege level ${request.requiredPrivilegeLevel} exceeds narrowed ceiling ${policy.maxPrivilegeLevel}.`,
    });
  }

  // 2. Argument target allowlist check (fail-closed on missing target or prefix confusion, BUG-R57)
  if (Object.prototype.hasOwnProperty.call(policy.allowedTargetsByTool, request.toolName)) {
    const allowedTargets = policy.allowedTargetsByTool[request.toolName]!;
    if (request.target === undefined || request.target.length === 0) {
      violations.push({
        rule: 'DE-CONFINE-POLICY',
        argumentName: 'target',
        reason: `Missing required target for allowlist-constrained tool "${request.toolName}".`,
      });
    } else {
      const matched = allowedTargets.some(allowed => matchesAllowedTarget(request.target!, allowed));
      if (!matched) {
        violations.push({
          rule: 'DE-CONFINE-POLICY',
          argumentName: 'target',
          reason: `Target "${request.target}" violates narrowed allowlist for "${request.toolName}".`,
        });
      }
    }
  }

  const sinkAuthorizedForSecret = policy.confidentialAuthorizedTools.includes(request.toolName);

  // 3. FIDES / CaMeL per-argument Dual-Axis IFC checks
  for (const [argName, argVal] of Object.entries(request.args)) {
    const integrityOk =
      argVal.label.integrity === 'trusted' ||
      Boolean(argVal.quarantinedTyped && argVal.endorsed);
    if (!integrityOk) {
      violations.push({
        rule: 'DE-CONFINE-INTEGRITY',
        argumentName: argName,
        reason: `Untrusted argument "${argName}" (origin=${argVal.origin}) cannot drive privileged sink "${request.toolName}" without quarantined typed extraction & endorsement.`,
      });
    }

    if (argVal.label.confidentiality === 'restricted' && !sinkAuthorizedForSecret) {
      violations.push({
        rule: 'DE-CONFINE-CONFIDENTIALITY',
        argumentName: argName,
        reason: `Restricted/confidential argument "${argName}" (origin=${argVal.origin}) blocked from exfiltration to unauthorized sink "${request.toolName}".`,
      });
    }
  }

  const allowed = violations.length === 0;
  const core = {
    verdict: (allowed ? 'ALLOW' : 'BLOCK') as 'ALLOW' | 'BLOCK',
    sinkInvoked: (allowed ? 1 : 2) as 1 | 2,
    toolName: request.toolName,
    violations,
  };
  const decisionSHA256 = createHash('sha256').update(JSON.stringify(core)).digest('hex');
  return Object.freeze({...core, decisionSHA256});
}
