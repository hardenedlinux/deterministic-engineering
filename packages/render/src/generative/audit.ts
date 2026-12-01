// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

import * as v from 'valibot';
import type {FigureInput} from '../figure';
import {deepFreeze} from '../immutable';
import {digest} from '../source/catalog';
import {extractSemanticSpec} from './pipeline';
import type {BitmapRenderBrief, GenerativeReceipt} from './types';

export const AUDITOR_MODES = ['agent-native', 'marlin-agent-core', 'callback', 'human'] as const;
export const AUDIT_VERDICTS = ['acceptable-candidate', 'needs-revision', 'rejected'] as const;

const nonempty = v.pipe(
  v.string(),
  v.check(value => value.trim().length > 0, 'Expected nonempty text'),
);

export const AuditorIdentitySchema = v.pipe(
  v.strictObject({
    mode: v.picklist(AUDITOR_MODES),
    runtime: nonempty,
    model: nonempty,
    notes: v.optional(nonempty),
  }),
  v.readonly(),
);

export const SubjectAuditCheckSchema = v.pipe(
  v.strictObject({
    id: nonempty,
    present: v.boolean(),
    legible: v.boolean(),
    note: v.optional(nonempty),
  }),
  v.readonly(),
);

export const RelationAuditCheckSchema = v.pipe(
  v.strictObject({
    id: nonempty,
    present: v.boolean(),
    directionAccurate: v.boolean(),
    labelAccurate: v.boolean(),
    note: v.optional(nonempty),
  }),
  v.readonly(),
);

export const TextDefectSchema = v.pipe(
  v.strictObject({
    expected: nonempty,
    observed: nonempty,
    severity: v.picklist(['minor', 'major']),
  }),
  v.readonly(),
);

export const EvidenceHonestyViolationSchema = v.pipe(
  v.strictObject({
    sourceRef: nonempty,
    description: nonempty,
  }),
  v.readonly(),
);

export const FidelityAuditInputSchema = v.pipe(
  v.strictObject({
    subjectChecks: v.pipe(v.array(SubjectAuditCheckSchema), v.readonly()),
    relationChecks: v.pipe(v.array(RelationAuditCheckSchema), v.readonly()),
    textDefects: v.pipe(v.array(TextDefectSchema), v.readonly()),
    evidenceHonestyViolations: v.pipe(v.array(EvidenceHonestyViolationSchema), v.readonly()),
    hallucinatedElements: v.pipe(v.array(nonempty), v.readonly()),
    visualQualityNotes: v.pipe(v.array(nonempty), v.readonly()),
    verdict: v.picklist(AUDIT_VERDICTS),
    summary: nonempty,
  }),
  v.readonly(),
);

export type AuditorMode = (typeof AUDITOR_MODES)[number];
export type AuditVerdict = (typeof AUDIT_VERDICTS)[number];
export type AuditorIdentity = v.InferOutput<typeof AuditorIdentitySchema>;
export type SubjectAuditCheck = v.InferOutput<typeof SubjectAuditCheckSchema>;
export type RelationAuditCheck = v.InferOutput<typeof RelationAuditCheckSchema>;
export type TextDefect = v.InferOutput<typeof TextDefectSchema>;
export type EvidenceHonestyViolation = v.InferOutput<typeof EvidenceHonestyViolationSchema>;
export type FidelityAuditInput = v.InferOutput<typeof FidelityAuditInputSchema>;

export interface AuditPacket {
  readonly packetSHA256: string;
  readonly candidateImagePath: string;
  readonly candidateSHA256: string;
  readonly inputBindingSHA256: string;
  readonly briefSHA256: string;
  readonly grammarSHA256: string;
  readonly grammarName: string;
  readonly requiredSubjects: readonly {readonly id: string; readonly label: string; readonly focal: boolean}[];
  readonly requiredRelations: readonly {
    readonly id: string;
    readonly srcLabel: string;
    readonly dstLabel: string;
    readonly label: string;
  }[];
  readonly evidenceConstraints: readonly {
    readonly sourceRef: string;
    readonly state: string;
    readonly excerpt: string;
  }[];
  readonly exactTextChecklist: readonly string[];
  readonly instructions: string;
}

export interface FidelityAuditMetrics {
  readonly requiredSubjectTotal: number;
  readonly requiredSubjectPassed: number;
  readonly requiredSubjectCoverage: number;
  readonly requiredRelationTotal: number;
  readonly requiredRelationPassed: number;
  readonly requiredRelationCoverage: number;
  readonly minorTextDefects: number;
  readonly majorTextDefects: number;
  readonly evidenceHonestyViolationCount: number;
  readonly hallucinatedElementCount: number;
}

export interface FidelityAuditReport {
  readonly kind: 'generative-fidelity-audit';
  readonly authority: 'candidate-audit-only';
  readonly auditSHA256: string;
  readonly packetSHA256: string;
  readonly candidateSHA256: string;
  readonly inputBindingSHA256: string;
  readonly briefSHA256: string;
  readonly grammarSHA256: string;
  readonly auditor: AuditorIdentity;
  readonly verdict: AuditVerdict;
  readonly metrics: FidelityAuditMetrics;
  readonly findings: FidelityAuditInput;
}

/**
 * Prepare a self-contained multimodal inspection packet so the host Agent (AR-native)
 * or Marlin Agent Core can visually audit a rendered bitmap candidate against the
 * locked FigureInput + Design + EvidenceProjection contract.
 */
export function prepareAuditPacket(
  input: FigureInput,
  brief: BitmapRenderBrief,
  receipt: GenerativeReceipt,
  candidateImagePath: string,
  candidateSHA256?: string,
): AuditPacket {
  const spec = extractSemanticSpec(input);
  if (brief.inputBindingSHA256 !== spec.inputBindingSHA256) {
    throw new Error('Audit packet brief does not match current FigureInput');
  }
  if (receipt.inputBindingSHA256 !== spec.inputBindingSHA256 || receipt.briefSHA256 !== brief.briefSHA256) {
    throw new Error('Audit packet GenerativeReceipt does not match FigureInput or BitmapRenderBrief');
  }
  if (!candidateImagePath.trim()) {
    throw new Error('Expected nonempty candidateImagePath');
  }

  const resolvedSHA = candidateSHA256 ?? receipt.output.pngSHA256;
  const validCandidateHashes = new Set([
    receipt.output.pngSHA256,
    ...(receipt.output.webpSHA256 ? [receipt.output.webpSHA256] : []),
  ]);
  if (!validCandidateHashes.has(resolvedSHA)) {
    throw new Error('candidateSHA256 does not match any output hash recorded in GenerativeReceipt');
  }

  const requiredSubjects = spec.subjects
    .filter(s => s.required)
    .map(s => ({id: s.id, label: s.label, focal: s.focal}));
  const requiredRelations = spec.relations
    .filter(r => r.required)
    .map(r => ({id: r.id, srcLabel: r.srcLabel, dstLabel: r.dstLabel, label: r.label}));
  const evidenceConstraints = spec.evidence.map(e => ({
    sourceRef: e.sourceRef,
    state: e.state,
    excerpt: e.excerpt,
  }));

  const instructions = [
    `Inspect the rendered candidate image at "${candidateImagePath}" using native multimodal vision.`,
    'Check EVERY requiredSubject (present & legible), EVERY requiredRelation (present, exact arrow direction, accurate label), spelling against exactTextChecklist, and evidence honesty.',
    'Flag an evidenceHonestyViolation if any missing/counter/conflict/stale/unknown observation is omitted or depicted as verified/approved/green checkmark.',
    'Set verdict to "acceptable-candidate" ONLY when 100% of required subjects and relations pass, majorTextDefects == 0, and evidenceHonestyViolations == 0.',
    'Note: Passing this candidate audit confers NO formal model approval, C, Q, or R authority.',
  ].join('\n');

  const core = {
    candidateImagePath,
    candidateSHA256: resolvedSHA,
    inputBindingSHA256: spec.inputBindingSHA256,
    briefSHA256: brief.briefSHA256,
    grammarSHA256: receipt.grammarSHA256,
    grammarName: receipt.grammarName,
    requiredSubjects,
    requiredRelations,
    evidenceConstraints,
    exactTextChecklist: brief.exactTextChecklist,
    instructions,
  };

  return deepFreeze({...core, packetSHA256: digest(JSON.stringify(core))});
}

/**
 * Validate and record a structured post-render semantic fidelity audit.
 * Fail-closed: refuses incomplete subject/relation accounting or false "acceptable-candidate"
 * verdicts when required semantics failed or evidence honesty was violated.
 */
export function recordFidelityAudit(
  packet: AuditPacket,
  rawFindings: unknown,
  rawAuditor: unknown,
): FidelityAuditReport {
  const findings = v.parse(FidelityAuditInputSchema, rawFindings);
  const auditor = v.parse(AuditorIdentitySchema, rawAuditor);

  const expectedSubjectIds = new Set(packet.requiredSubjects.map(s => s.id));
  const seenSubjectIds = new Set<string>();
  for (const check of findings.subjectChecks) {
    if (!expectedSubjectIds.has(check.id)) {
      throw new Error(`Audit references unknown required subject id: ${check.id}`);
    }
    if (seenSubjectIds.has(check.id)) {
      throw new Error(`Duplicate subject audit entry: ${check.id}`);
    }
    seenSubjectIds.add(check.id);
  }
  for (const id of expectedSubjectIds) {
    if (!seenSubjectIds.has(id)) {
      throw new Error(`Incomplete audit: missing required subject check for ${id}`);
    }
  }

  const expectedRelationIds = new Set(packet.requiredRelations.map(r => r.id));
  const seenRelationIds = new Set<string>();
  for (const check of findings.relationChecks) {
    if (!expectedRelationIds.has(check.id)) {
      throw new Error(`Audit references unknown required relation id: ${check.id}`);
    }
    if (seenRelationIds.has(check.id)) {
      throw new Error(`Duplicate relation audit entry: ${check.id}`);
    }
    seenRelationIds.add(check.id);
  }
  for (const id of expectedRelationIds) {
    if (!seenRelationIds.has(id)) {
      throw new Error(`Incomplete audit: missing required relation check for ${id}`);
    }
  }

  const requiredSubjectTotal = packet.requiredSubjects.length;
  const requiredSubjectPassed = findings.subjectChecks.filter(c => c.present && c.legible).length;
  const requiredRelationTotal = packet.requiredRelations.length;
  const requiredRelationPassed = findings.relationChecks.filter(
    c => c.present && c.directionAccurate && c.labelAccurate,
  ).length;
  const minorTextDefects = findings.textDefects.filter(d => d.severity === 'minor').length;
  const majorTextDefects = findings.textDefects.filter(d => d.severity === 'major').length;
  const evidenceHonestyViolationCount = findings.evidenceHonestyViolations.length;
  const hallucinatedElementCount = findings.hallucinatedElements.length;

  const metrics: FidelityAuditMetrics = {
    requiredSubjectTotal,
    requiredSubjectPassed,
    requiredSubjectCoverage: requiredSubjectTotal === 0 ? 1 : Number((requiredSubjectPassed / requiredSubjectTotal).toFixed(4)),
    requiredRelationTotal,
    requiredRelationPassed,
    requiredRelationCoverage: requiredRelationTotal === 0 ? 1 : Number((requiredRelationPassed / requiredRelationTotal).toFixed(4)),
    minorTextDefects,
    majorTextDefects,
    evidenceHonestyViolationCount,
    hallucinatedElementCount,
  };

  if (findings.verdict === 'acceptable-candidate') {
    const reasons: string[] = [];
    if (requiredSubjectPassed < requiredSubjectTotal) {
      reasons.push(`required subjects ${requiredSubjectPassed}/${requiredSubjectTotal}`);
    }
    if (requiredRelationPassed < requiredRelationTotal) {
      reasons.push(`required relations ${requiredRelationPassed}/${requiredRelationTotal}`);
    }
    if (majorTextDefects > 0) {
      reasons.push(`${majorTextDefects} major text defect(s)`);
    }
    if (evidenceHonestyViolationCount > 0) {
      reasons.push(`${evidenceHonestyViolationCount} evidence-honesty violation(s)`);
    }
    if (reasons.length > 0) {
      throw new Error(
        `Fail-closed audit refusal: cannot mark candidate "acceptable-candidate" with ${reasons.join(', ')}`,
      );
    }
  }

  const reportCore = {
    kind: 'generative-fidelity-audit' as const,
    authority: 'candidate-audit-only' as const,
    packetSHA256: packet.packetSHA256,
    candidateSHA256: packet.candidateSHA256,
    inputBindingSHA256: packet.inputBindingSHA256,
    briefSHA256: packet.briefSHA256,
    grammarSHA256: packet.grammarSHA256,
    auditor,
    verdict: findings.verdict,
    metrics,
    findings,
  };

  return deepFreeze({
    ...reportCore,
    auditSHA256: digest(JSON.stringify(reportCore)),
  });
}
