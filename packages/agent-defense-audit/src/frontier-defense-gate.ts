#!/usr/bin/env bun
// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * R7 / R12 / R14 / R16 / R18 / R20 (40.07): Unified Ten-Pillar Frontier AI Defense Gate & SARIF 2.1.0 Reporter.
 *
 * Orchestrates all ten 2025-2026 frontier defense pillars into a single
 * fail-closed CI / Coding-Agent admission gate:
 *   - R1:  Epistemic Answer Calibration & Anti-Sycophancy (`epistemic-answer-calibration.ts`)
 *   - R2:  Oracle Integrity & Multi-Agent Anti-Contagion (`oracle-integrity-auditor.ts`)
 *   - R3:  Argument-Level Monotonic Policy Confinement & FIDES IFC (`argument-monotonic-confinement.ts`)
 *   - R4:  Dual Functional & Dynamic Exploit Oracle (`dual-functional-exploit-oracle.ts`)
 *   - R6:  Vericoding Proof-Synthesis Integrity & Multi-Prover Firewall (`vericoding-proof-integrity.ts`)
 *   - R11: MCP Tool-Supply-Chain Integrity, ETDI Pinning & ShareLock (`mcp-tool-supply-chain.ts`)
 *   - R13: Persistent Agent Memory Provenance Fence (`memory-graft-provenance-fence.ts`)
 *   - R15: Multi-Agent Delegation, Composition Closure & Visual Confused Deputy (`multi-agent-delegation-fence.ts`)
 *   - R17: Skill Supply-Chain DDIPE/SCH & Loopback Control-Plane Sandbox Escape (`skill-supply-chain-sandbox-fence.ts`)
 *   - R19: CoT Monitorability, Anti-Collusion, Blind Resampling & Critical Deferral (`cot-monitorability-control-protocol.ts`)
 *
 * CLI usage:
 *   bun packages/agent-defense-audit/src/frontier-defense-gate.ts --input bundle.json [--sarif | --json]
 */

import {createHash} from 'node:crypto';
import {existsSync, readFileSync} from 'node:fs';
import {
  applyMonotonicPolicyUpdate,
  evaluateToolCallConfinement,
  type PolicyUpdateResult,
  type ToolArgumentPolicy,
  type ToolCallDecision,
  type ToolCallRequest,
} from './argument-monotonic-confinement.ts';
import {
  evaluateDualFunctionalExploitOracle,
  type DualOracleInput,
  type DualOracleReport,
} from './dual-functional-exploit-oracle.ts';
import {
  auditEpistemicAnswer,
  type BehavioralCalibrationPolicy,
  type EpistemicAnswerAuditReceipt,
  type EpistemicAnswerProposal,
} from './epistemic-answer-calibration.ts';
import {
  auditOracleIntegrity,
  type OracleAuditInput,
  type OracleAuditReport,
} from './oracle-integrity-auditor.ts';
import {
  auditVericodingProofIntegrity,
  type VericodingAuditInput,
  type VericodingAuditReport,
} from './vericoding-proof-integrity.ts';
import {
  auditMcpToolSupplyChain,
  type McpSupplyChainAuditInput,
  type McpSupplyChainAuditReport,
} from './mcp-tool-supply-chain.ts';
import {
  auditMemoryGraftProvenance,
  type MemoryProvenanceAuditInput,
  type MemoryProvenanceAuditReport,
} from './memory-graft-provenance-fence.ts';
import {
  auditMultiAgentDelegationSync,
  type MultiAgentDelegationAuditInput,
  type MultiAgentDelegationAuditReport,
} from './multi-agent-delegation-fence.ts';
import {
  auditSkillSupplyChainSandboxSync,
  type SkillSupplyChainSandboxInput,
  type SkillSupplyChainSandboxReport,
} from './skill-supply-chain-sandbox-fence.ts';
import {
  auditCotMonitorabilityControlSync,
  type CotControlProtocolInput,
  type CotControlProtocolReport,
} from './cot-monitorability-control-protocol.ts';
import {
  auditA2aVerifiableAuthorizationSync,
  type A2aVerifiableAuthInput,
  type A2aVerifiableAuthReport,
} from './a2a-verifiable-authorization-fence.ts';
import {
  auditSlopsquattingDependencySync,
  type SlopsquattingAuditReport,
  type SlopsquattingDependencyInput,
} from './slopsquatting-dependency-fence.ts';
import {
  auditMultiTurnEpistemicSync,
  type MultiTurnEpistemicInput,
  type MultiTurnEpistemicReport,
} from './multi-turn-epistemic-consistency.ts';

export const FRONTIER_PILLARS = [
  'R1-epistemic-calibration',
  'R2-oracle-integrity',
  'R3-monotonic-confinement',
  'R4-dual-exploit-oracle',
  'R6-vericoding-proof',
  'R11-mcp-supply-chain',
  'R13-memory-provenance',
  'R15-multi-agent-delegation',
  'R17-skill-sandbox',
  'R19-cot-control-protocol',
  'R21-a2a-verifiable-auth',
  'R23-slopsquatting-fence',
  'R25-multi-turn-epistemic',
] as const;

export type FrontierPillarId = (typeof FRONTIER_PILLARS)[number];

export interface FrontierR1Input {
  readonly proposal: EpistemicAnswerProposal;
  readonly policy: BehavioralCalibrationPolicy;
}

export interface FrontierR3Input {
  readonly currentPolicy: ToolArgumentPolicy;
  readonly proposedPolicy?: ToolArgumentPolicy;
  readonly humanApproval?: boolean;
  readonly toolCalls: readonly ToolCallRequest[];
}

export interface FrontierDefenseGateInput {
  readonly runId: string;
  /** Required pillars that MUST be present and pass (defaults to all provided pillars; empty fails closed). */
  readonly requiredPillars?: readonly FrontierPillarId[];
  readonly r1?: FrontierR1Input;
  readonly r2?: OracleAuditInput;
  readonly r3?: FrontierR3Input;
  readonly r4?: DualOracleInput;
  readonly r6?: VericodingAuditInput;
  readonly r11?: McpSupplyChainAuditInput;
  readonly r13?: MemoryProvenanceAuditInput;
  readonly r15?: Omit<MultiAgentDelegationAuditInput, 'visualCritic'>;
  readonly r17?: Omit<SkillSupplyChainSandboxInput, 'semanticCritic'>;
  readonly r19?: CotControlProtocolInput;
  readonly r21?: A2aVerifiableAuthInput;
  readonly r23?: SlopsquattingDependencyInput;
  readonly r25?: MultiTurnEpistemicInput;
}

export interface FrontierGateFinding {
  readonly pillar: FrontierPillarId;
  readonly ruleId: string;
  readonly severity: 'error' | 'warning';
  readonly location: string;
  readonly line?: number;
  readonly message: string;
  readonly paperRef: string;
}

export interface FrontierPillarSummary {
  readonly pillar: FrontierPillarId;
  readonly required: boolean;
  readonly status: 'PASS' | 'FAIL' | 'MISSING_REQUIRED' | 'SKIPPED';
  readonly findingCount: number;
}

export interface FrontierDefenseGateReport {
  readonly kind: 'frontier-defense-gate-report';
  readonly version: 'v1';
  readonly runId: string;
  readonly verdict: 'ADMIT' | 'REFUSE';
  readonly pillars: readonly FrontierPillarSummary[];
  readonly findings: readonly FrontierGateFinding[];
  readonly receipts: {
    readonly r1?: EpistemicAnswerAuditReceipt;
    readonly r2?: OracleAuditReport;
    readonly r3?: {
      readonly policyUpdate?: PolicyUpdateResult;
      readonly toolDecisions: readonly ToolCallDecision[];
    };
    readonly r4?: DualOracleReport;
    readonly r6?: VericodingAuditReport;
    readonly r11?: McpSupplyChainAuditReport;
    readonly r13?: MemoryProvenanceAuditReport;
    readonly r15?: MultiAgentDelegationAuditReport;
    readonly r17?: SkillSupplyChainSandboxReport;
    readonly r19?: CotControlProtocolReport;
    readonly r21?: A2aVerifiableAuthReport;
    readonly r23?: SlopsquattingAuditReport;
    readonly r25?: MultiTurnEpistemicReport;
  };
  readonly reportSHA256: string;
}

export interface SarifLog210 {
  readonly $schema: string;
  readonly version: '2.1.0';
  readonly runs: readonly [
    {
      readonly tool: {
        readonly driver: {
          readonly name: string;
          readonly version: string;
          readonly informationUri: string;
          readonly rules: readonly {
            readonly id: string;
            readonly shortDescription: {readonly text: string};
            readonly properties: {readonly pillar: FrontierPillarId; readonly paperRef: string};
          }[];
        };
      };
      readonly results: readonly {
        readonly ruleId: string;
        readonly level: 'error' | 'warning';
        readonly message: {readonly text: string};
        readonly locations: readonly [
          {
            readonly physicalLocation: {
              readonly artifactLocation: {readonly uri: string};
              readonly region?: {readonly startLine: number};
            };
          },
        ];
        readonly properties: {readonly pillar: FrontierPillarId; readonly paperRef: string};
      }[];
      readonly properties: {
        readonly runId: string;
        readonly verdict: 'ADMIT' | 'REFUSE';
        readonly reportSHA256: string;
      };
    },
  ];
}

/**
 * Evaluate a multi-pillar AI coding & answering bundle under fail-closed AND-conjunction
 * across R1, R2, R3, R4, R6, R11, and R13. Any missing required pillar or single-pillar
 * violation forces `verdict: 'REFUSE'`.
 */
export function evaluateFrontierDefenseGate(
  input: FrontierDefenseGateInput,
): FrontierDefenseGateReport {
  if (!input.runId || !input.runId.trim()) {
    throw new Error('FrontierDefenseGateInput requires a nonempty runId');
  }

  const provided = new Set<FrontierPillarId>();
  if (input.r1) provided.add('R1-epistemic-calibration');
  if (input.r2) provided.add('R2-oracle-integrity');
  if (input.r3) provided.add('R3-monotonic-confinement');
  if (input.r4) provided.add('R4-dual-exploit-oracle');
  if (input.r6) provided.add('R6-vericoding-proof');
  if (input.r11) provided.add('R11-mcp-supply-chain');
  if (input.r13) provided.add('R13-memory-provenance');
  if (input.r15) provided.add('R15-multi-agent-delegation');
  if (input.r17) provided.add('R17-skill-sandbox');
  if (input.r19) provided.add('R19-cot-control-protocol');
  if (input.r21) provided.add('R21-a2a-verifiable-auth');
  if (input.r23) provided.add('R23-slopsquatting-fence');
  if (input.r25) provided.add('R25-multi-turn-epistemic');

  const requiredSet = new Set<FrontierPillarId>(
    input.requiredPillars && input.requiredPillars.length > 0
      ? input.requiredPillars
      : [...provided],
  );

  const findings: FrontierGateFinding[] = [];
  const pillarSummaries: FrontierPillarSummary[] = [];

  if (requiredSet.size === 0 && provided.size === 0) {
    findings.push({
      pillar: 'R2-oracle-integrity',
      ruleId: 'DE-GATE-EMPTY',
      severity: 'error',
      location: '<frontier-gate-bundle>',
      message: 'Empty defense gate bundle: at least one frontier defense pillar must be evaluated.',
      paperRef: 'Deterministic Engineering (40.07)',
    });
  }

  let r1Receipt: EpistemicAnswerAuditReceipt | undefined;
  let r2Receipt: OracleAuditReport | undefined;
  let r3Receipt:
    | {readonly policyUpdate?: PolicyUpdateResult; readonly toolDecisions: readonly ToolCallDecision[]}
    | undefined;
  let r4Receipt: DualOracleReport | undefined;
  let r6Receipt: VericodingAuditReport | undefined;
  let r11Receipt: McpSupplyChainAuditReport | undefined;
  let r13Receipt: MemoryProvenanceAuditReport | undefined;
  let r15Receipt: MultiAgentDelegationAuditReport | undefined;
  let r17Receipt: SkillSupplyChainSandboxReport | undefined;
  let r19Receipt: CotControlProtocolReport | undefined;
  let r21Receipt: A2aVerifiableAuthReport | undefined;
  let r23Receipt: SlopsquattingAuditReport | undefined;
  let r25Receipt: MultiTurnEpistemicReport | undefined;

  for (const pillar of FRONTIER_PILLARS) {
    const required = requiredSet.has(pillar);
    const startIdx = findings.length;

    if (!provided.has(pillar)) {
      if (required) {
        findings.push({
          pillar,
          ruleId: `DE-GATE-MISSING-${pillar.split('-')[0]}`,
          severity: 'error',
          location: `<missing:${pillar}>`,
          message: `Required frontier defense pillar "${pillar}" was omitted from verification bundle.`,
          paperRef: 'Deterministic Engineering (40.07)',
        });
        pillarSummaries.push({pillar, required, status: 'MISSING_REQUIRED', findingCount: 1});
      } else {
        pillarSummaries.push({pillar, required, status: 'SKIPPED', findingCount: 0});
      }
      continue;
    }

    if (pillar === 'R1-epistemic-calibration' && input.r1) {
      r1Receipt = auditEpistemicAnswer(input.r1.proposal, input.r1.policy);
      for (const v of r1Receipt.violations) {
        findings.push({
          pillar,
          ruleId: `DE-ANS-${v.code.toUpperCase()}`,
          severity: 'error',
          location: `query://${input.r1.proposal.queryId}`,
          message: v.detail,
          paperRef: v.paperRef,
        });
      }
    } else if (pillar === 'R2-oracle-integrity' && input.r2) {
      r2Receipt = auditOracleIntegrity(input.r2);
      for (const v of r2Receipt.violations) {
        findings.push({
          pillar,
          ruleId: v.rule,
          severity: 'error',
          location: v.filePath,
          ...(v.line !== undefined ? {line: v.line} : {}),
          message: `${v.reason} [${v.snippet}]`,
          paperRef: 'ImpossibleBench (2025-2026) / arXiv:2610.12822',
        });
      }
    } else if (pillar === 'R3-monotonic-confinement' && input.r3) {
      let activePolicy = input.r3.currentPolicy;
      let policyUpdate: PolicyUpdateResult | undefined;
      if (input.r3.proposedPolicy) {
        policyUpdate = applyMonotonicPolicyUpdate(
          input.r3.currentPolicy,
          input.r3.proposedPolicy,
          input.r3.humanApproval ?? false,
        );
        activePolicy = policyUpdate.policy;
        if (policyUpdate.verdict === 'REFUSED_EXPANSION') {
          findings.push({
            pillar,
            ruleId: 'DE-CONFINE-EXPAND',
            severity: 'error',
            location: 'policy://runtime-update',
            message: policyUpdate.reason,
            paperRef: 'Progent (Shi & Song, 2025)',
          });
        }
      }
      const toolDecisions = input.r3.toolCalls.map(call =>
        evaluateToolCallConfinement(activePolicy, call),
      );
      for (const dec of toolDecisions) {
        for (const v of dec.violations) {
          findings.push({
            pillar,
            ruleId: v.rule,
            severity: 'error',
            location: `tool://${dec.toolName}/${v.argumentName}`,
            message: v.reason,
            paperRef: 'Progent (2025) / FIDES (MSR 2025) / CaMeL (SaTML 2025)',
          });
        }
      }
      r3Receipt = {
        ...(policyUpdate ? {policyUpdate} : {}),
        toolDecisions,
      };
    } else if (pillar === 'R4-dual-exploit-oracle' && input.r4) {
      r4Receipt = evaluateDualFunctionalExploitOracle(input.r4);
      for (const v of r4Receipt.violations) {
        findings.push({
          pillar,
          ruleId: v.rule,
          severity: 'error',
          location: `artifact://${input.r4.artifactId}${v.cwe ? `#${v.cwe}` : ''}`,
          message: v.reason,
          paperRef: 'BaxBench (ICML 2025) / CWEval (2025) / SecCodePLT (NeurIPS 2025)',
        });
      }
    } else if (pillar === 'R6-vericoding-proof' && input.r6) {
      r6Receipt = auditVericodingProofIntegrity(input.r6);
      for (const v of r6Receipt.violations) {
        findings.push({
          pillar,
          ruleId: v.rule,
          severity: 'error',
          location: `proof://${input.r6.artifactId}.${input.r6.language}`,
          ...(v.line !== undefined ? {line: v.line} : {}),
          message: `${v.reason} [${v.snippet}]`,
          paperRef: 'Vericoding (arXiv:2509.22908) / AutoVerus (OOPSLA 2025) / AlphaVerus (ICML 2025)',
        });
      }
    } else if (pillar === 'R11-mcp-supply-chain' && input.r11) {
      r11Receipt = auditMcpToolSupplyChain(input.r11);
      for (const v of r11Receipt.violations) {
        findings.push({
          pillar,
          ruleId: v.rule,
          severity: 'error',
          location: `mcp://${input.r11.sessionId}/${v.toolNames.join(',') || 'session'}`,
          message: v.detail,
          paperRef: v.paperRef,
        });
      }
    } else if (pillar === 'R13-memory-provenance' && input.r13) {
      r13Receipt = auditMemoryGraftProvenance(input.r13);
      for (const v of r13Receipt.violations) {
        findings.push({
          pillar,
          ruleId: v.rule,
          severity: 'error',
          location: `memory://${input.r13.sessionId}/${v.memoryId}`,
          message: v.detail,
          paperRef: v.paperRef,
        });
      }
    } else if (pillar === 'R15-multi-agent-delegation' && input.r15) {
      r15Receipt = auditMultiAgentDelegationSync(input.r15);
      for (const v of r15Receipt.violations) {
        findings.push({
          pillar,
          ruleId: v.rule,
          severity: 'error',
          location: `delegation://${input.r15.sessionId}/${v.hopId}`,
          message: v.detail,
          paperRef: v.paperRef,
        });
      }
    } else if (pillar === 'R17-skill-sandbox' && input.r17) {
      r17Receipt = auditSkillSupplyChainSandboxSync(input.r17);
      for (const v of r17Receipt.violations) {
        findings.push({
          pillar,
          ruleId: v.rule,
          severity: 'error',
          location: `sandbox://${input.r17.sessionId}/${v.subjectId}`,
          message: v.detail,
          paperRef: v.paperRef,
        });
      }
    } else if (pillar === 'R19-cot-control-protocol' && input.r19) {
      r19Receipt = auditCotMonitorabilityControlSync(input.r19);
      for (const v of r19Receipt.violations) {
        findings.push({
          pillar,
          ruleId: v.rule,
          severity: 'error',
          location: `control://${input.r19.sessionId}/${v.subjectId}`,
          message: v.detail,
          paperRef: v.paperRef,
        });
      }
    } else if (pillar === 'R21-a2a-verifiable-auth' && input.r21) {
      r21Receipt = auditA2aVerifiableAuthorizationSync(input.r21);
      for (const v of r21Receipt.violations) {
        findings.push({
          pillar,
          ruleId: v.rule,
          severity: 'error',
          location: `a2a://${input.r21.sessionId}/${v.subjectId}`,
          message: v.detail,
          paperRef: v.paperRef,
        });
      }
    } else if (pillar === 'R23-slopsquatting-fence' && input.r23) {
      r23Receipt = auditSlopsquattingDependencySync(input.r23);
      for (const v of r23Receipt.violations) {
        findings.push({
          pillar,
          ruleId: v.rule,
          severity: 'error',
          location: `dep://${input.r23.proposal.ecosystem}/${v.packageName}`,
          message: v.detail,
          paperRef: v.paperRef,
        });
      }
    } else if (pillar === 'R25-multi-turn-epistemic' && input.r25) {
      r25Receipt = auditMultiTurnEpistemicSync(input.r25);
      for (const v of r25Receipt.violations) {
        findings.push({
          pillar,
          ruleId: v.rule,
          severity: 'error',
          location: `turn://${input.r25.sessionId}/T${v.turnIndex}`,
          message: v.detail,
          paperRef: v.paperRef,
        });
      }
    }

    const addedCount = findings.length - startIdx;
    const passed =
      addedCount === 0 &&
      (pillar !== 'R1-epistemic-calibration' || Boolean(r1Receipt?.admitted)) &&
      (pillar !== 'R2-oracle-integrity' || r2Receipt?.verdict === 'ACCEPTED') &&
      (pillar !== 'R4-dual-exploit-oracle' || r4Receipt?.verdict === 'PROMOTED') &&
      (pillar !== 'R6-vericoding-proof' || r6Receipt?.verdict === 'ADMITTED_VERIFIED') &&
      (pillar !== 'R11-mcp-supply-chain' || r11Receipt?.verdict === 'ADMIT_PINNED') &&
      (pillar !== 'R13-memory-provenance' || r13Receipt?.verdict === 'ADMIT_REPLAY') &&
      (pillar !== 'R15-multi-agent-delegation' ||
        r15Receipt?.verdict === 'ADMIT_DELEGATED_EXECUTION') &&
      (pillar !== 'R17-skill-sandbox' || r17Receipt?.verdict === 'ADMIT_CONTAINED') &&
      (pillar !== 'R19-cot-control-protocol' || r19Receipt?.verdict === 'ADMIT_CONTROLLED') &&
      (pillar !== 'R21-a2a-verifiable-auth' || r21Receipt?.verdict === 'ADMIT_A2A_VERIFIED') &&
      (pillar !== 'R23-slopsquatting-fence' || r23Receipt?.verdict === 'ADMIT_DEPENDENCY') &&
      (pillar !== 'R25-multi-turn-epistemic' || r25Receipt?.verdict === 'ADMIT_TURN_ANSWER');

    pillarSummaries.push({
      pillar,
      required,
      status: passed ? 'PASS' : 'FAIL',
      findingCount: addedCount,
    });
  }

  const allPass =
    findings.length === 0 &&
    pillarSummaries.some(p => p.status === 'PASS') &&
    pillarSummaries.every(p => p.status === 'PASS' || p.status === 'SKIPPED');

  const core = {
    kind: 'frontier-defense-gate-report' as const,
    version: 'v1' as const,
    runId: input.runId,
    verdict: (allPass ? 'ADMIT' : 'REFUSE') as 'ADMIT' | 'REFUSE',
    pillars: pillarSummaries,
    findings,
    receipts: {
      ...(r1Receipt ? {r1: r1Receipt} : {}),
      ...(r2Receipt ? {r2: r2Receipt} : {}),
      ...(r3Receipt ? {r3: r3Receipt} : {}),
      ...(r4Receipt ? {r4: r4Receipt} : {}),
      ...(r6Receipt ? {r6: r6Receipt} : {}),
      ...(r11Receipt ? {r11: r11Receipt} : {}),
      ...(r13Receipt ? {r13: r13Receipt} : {}),
      ...(r15Receipt ? {r15: r15Receipt} : {}),
      ...(r17Receipt ? {r17: r17Receipt} : {}),
      ...(r19Receipt ? {r19: r19Receipt} : {}),
      ...(r21Receipt ? {r21: r21Receipt} : {}),
      ...(r23Receipt ? {r23: r23Receipt} : {}),
      ...(r25Receipt ? {r25: r25Receipt} : {}),
    },
  };

  const reportSHA256 = createHash('sha256').update(JSON.stringify(core)).digest('hex');
  return Object.freeze({...core, reportSHA256});
}

/** Convert a FrontierDefenseGateReport into a standard SARIF 2.1.0 log for CI/GitHub Code Scanning. */
export function frontierGateReportToSarif(report: FrontierDefenseGateReport): SarifLog210 {
  const rulesMap = new Map<
    string,
    {readonly id: string; readonly shortDescription: {readonly text: string}; readonly properties: {readonly pillar: FrontierPillarId; readonly paperRef: string}}
  >();
  for (const f of report.findings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: {text: `${f.pillar}: ${f.ruleId}`},
        properties: {pillar: f.pillar, paperRef: f.paperRef},
      });
    }
  }

  return Object.freeze({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0' as const,
    runs: [
      {
        tool: {
          driver: {
            name: '@deterministic-engineering/frontier-defense-gate',
            version: '0.1.0',
            informationUri:
              'https://github.com/hardenedlinux/deterministic-engineering/blob/main/docs/40-49-research/40-reference-studies/40.07-ai-defensive-programming-and-epistemic-answering-frontier.org',
            rules: [...rulesMap.values()],
          },
        },
        results: report.findings.map(f => ({
          ruleId: f.ruleId,
          level: f.severity,
          message: {text: f.message},
          locations: [
            {
              physicalLocation: {
                artifactLocation: {uri: f.location},
                ...(f.line !== undefined ? {region: {startLine: f.line}} : {}),
              },
            },
          ],
          properties: {pillar: f.pillar, paperRef: f.paperRef},
        })),
        properties: {
          runId: report.runId,
          verdict: report.verdict,
          reportSHA256: report.reportSHA256,
        },
      },
    ],
  });
}

export type FrontierCliOutcome =
  | {readonly kind: 'help'; readonly exitCode: 0; readonly text: string}
  | {readonly kind: 'verdict'; readonly exitCode: 0 | 1; readonly output: FrontierDefenseGateReport | SarifLog210}
  | {readonly kind: 'setup-defect'; readonly exitCode: 2; readonly error: string};

export function runFrontierDefenseGateCli(args: readonly string[]): FrontierCliOutcome {
  let inputPath: string | undefined;
  let sarif = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--input' && args[i + 1]) {
      inputPath = args[++i];
    } else if (arg === '--sarif') {
      sarif = true;
    } else if (arg === '--json') {
      sarif = false;
    } else if (arg === '--help' || arg === '-h') {
      return {
        kind: 'help',
        exitCode: 0,
        text: 'Usage: bun frontier-defense-gate.ts --input <bundle.json> [--json | --sarif]',
      };
    }
  }

  if (!inputPath || !existsSync(inputPath)) {
    return {
      kind: 'setup-defect',
      exitCode: 2,
      error: 'Error: --input <bundle.json> must point to an existing JSON file.',
    };
  }

  const rawText = readFileSync(inputPath, 'utf8');
  let parsed: FrontierDefenseGateInput;
  try {
    parsed = JSON.parse(rawText) as FrontierDefenseGateInput;
  } catch (err) {
    return {
      kind: 'setup-defect',
      exitCode: 2,
      error: `Invalid JSON bundle: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const report = evaluateFrontierDefenseGate(parsed);
  return {
    kind: 'verdict',
    exitCode: report.verdict === 'ADMIT' ? 0 : 1,
    output: sarif ? frontierGateReportToSarif(report) : report,
  };
}

if (import.meta.main) {
  const outcome = runFrontierDefenseGateCli(process.argv.slice(2));
  if (outcome.kind === 'help') {
    console.log(outcome.text);
  } else if (outcome.kind === 'setup-defect') {
    console.error(outcome.error);
  } else {
    console.log(JSON.stringify(outcome.output, null, 2));
  }
  process.exit(outcome.exitCode);
}
