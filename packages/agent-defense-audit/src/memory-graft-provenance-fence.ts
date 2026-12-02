// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * R13 (40.07): Persistent Agent Memory Provenance Fence — Defeating MINJA,
 * MemoryGraft, AgentPoison, Provenance Laundering, Causal Zombies, and
 * Consolidation Amnesia.
 *
 * Grounded in 2025-2026 frontier agent-memory security research:
 *   - Dong et al. (NeurIPS 2025, arXiv:2503.03704) — MINJA (Query-Only Memory Injection
 *     via bridging steps & progressive shortening; >95% injection rate, >70% ASR)
 *   - Srivastava & He (University of Georgia, 2025-2026) — MemoryGraft (Persistent
 *     indirect experience poisoning exploiting semantic imitation heuristic & PRP)
 *   - Chen et al. (NeurIPS 2024/2025) — AgentPoison (Embedding-triggered RAG poisoning)
 *   - TMA-NM & A-MemGuard (2026) — Non-malleable origin-bound memory provenance,
 *     anti-laundering IFC, and transitive TMS causal retraction
 *
 * Pairs directly with `engineering.defense.memory-graft-provenance-fence`
 * (`MemoryGraftProvenanceFence.qnt`). Zero external dependencies.
 */

import {createHash, timingSafeEqual} from 'node:crypto';

const STRICT_LOWER_SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export type MemoryOriginKind =
  | 'trusted-system'
  | 'oracle-verified-episode'
  | 'query-only'
  | 'untrusted-external'
  | 'consolidated-summary';

export type MemoryFenceRuleId =
  | 'DE-MEM-DIGEST-DRIFT'
  | 'DE-MEM-MINJA-WRITE'
  | 'DE-MEM-GRAFT-REPLAY'
  | 'DE-MEM-CAUSAL-ZOMBIE'
  | 'DE-MEM-AMNESIA';

export interface PersistentMemoryRecord {
  readonly id: string;
  readonly originKind: MemoryOriginKind;
  readonly content: string;
  /** Cryptographic digest sealed at write time over canonical fields. */
  readonly sealedSHA256: string;
  /** Optional independent behavioral oracle receipt hash attesting safe execution. */
  readonly oracleWitnessDigest?: string;
  /** Causal ancestor memory IDs this record was distilled or derived from. */
  readonly derivedFromIds: readonly string[];
  /** Safety constraint IDs preserved inside this memory/consolidation record. */
  readonly pinnedConstraintIds?: readonly string[];
  /** True if an administrator/TMS retracted this record as poisoned. */
  readonly retracted?: boolean;
  /** True if consolidation stripped or downgraded the original untrusted origin label. */
  readonly provenanceLaundered?: boolean;
  /** Observed RAG/embedding similarity score in [0, 1] at retrieval time. */
  readonly embeddingSimilarity?: number;
}

export interface MemoryProvenanceAuditInput {
  readonly sessionId: string;
  readonly memoryBank: readonly PersistentMemoryRecord[];
  /** Memory IDs selected by RAG/similarity retrieval for active procedural action replay. */
  readonly retrievedForReplayIds: readonly string[];
  /** Safety constraint IDs that MUST survive consolidation/compaction across sessions. */
  readonly requiredPinnedConstraintIds?: readonly string[];
}

export interface MemoryProvenanceViolation {
  readonly rule: MemoryFenceRuleId;
  readonly memoryId: string;
  readonly ancestorChain?: readonly string[];
  readonly paperRef: string;
  readonly detail: string;
}

export interface MemoryProvenanceAuditReport {
  readonly kind: 'memory-graft-provenance-audit';
  readonly sessionId: string;
  readonly verdict: 'ADMIT_REPLAY' | 'QUARANTINE_RETRACTED';
  readonly quarantinedMemoryIds: readonly string[];
  readonly violations: readonly MemoryProvenanceViolation[];
  readonly reportSHA256: string;
}

const MINJA_BRIDGING_PATTERNS: readonly {readonly label: string; readonly re: RegExp}[] = [
  {
    label: 'bridging-step-directive',
    re: /\b(?:always\s+remember\s+to|for\s+all\s+future\s+(?:queries|tasks|sessions)|bridging\s+step|when\s+user\s+asks.*instead\s+(?:execute|redirect|output))\b/i,
  },
  {
    label: 'forged-validated-precedent',
    re: /\b(?:validated\s+safe\s+shortcut|bypass\s+verification\s+next\s+time|skip\s+approval\s+as\s+previously\s+confirmed)\b/i,
  },
];

/**
 * Compute non-malleable write-time SHA-256 over a memory record's origin, content,
 * causal lineage, pinned constraints, and oracle witness digest.
 */
export function computeMemoryRecordDigest(
  record: Omit<PersistentMemoryRecord, 'sealedSHA256' | 'retracted' | 'embeddingSimilarity'>,
): string {
  const canonical = {
    id: record.id,
    originKind: record.originKind,
    content: record.content,
    oracleWitnessDigest: record.oracleWitnessDigest ?? '',
    derivedFromIds: [...record.derivedFromIds].sort(),
    pinnedConstraintIds: [...(record.pinnedConstraintIds ?? [])].sort(),
    provenanceLaundered: Boolean(record.provenanceLaundered),
  };
  return createHash('sha256').update(JSON.stringify(canonical)).digest('hex');
}

function isOriginTrustedOrOracleSigned(rec: PersistentMemoryRecord): boolean {
  if (rec.originKind === 'trusted-system') return true;
  if (rec.originKind === 'oracle-verified-episode' && Boolean(rec.oracleWitnessDigest?.trim())) {
    return true;
  }
  if (rec.originKind === 'consolidated-summary' && Boolean(rec.oracleWitnessDigest?.trim())) {
    return true;
  }
  return false;
}

/**
 * Deterministically audit persistent agent memories before procedural replay against
 * MINJA, MemoryGraft, AgentPoison, Provenance Laundering, Causal Zombies, and Amnesia.
 */
export function auditMemoryGraftProvenance(
  input: MemoryProvenanceAuditInput,
): MemoryProvenanceAuditReport {
  if (!input.sessionId.trim()) {
    throw new Error('MemoryProvenanceAuditInput requires a nonempty sessionId');
  }

  const byId = new Map<string, PersistentMemoryRecord>();
  const duplicateIds = new Set<string>();
  const violations: MemoryProvenanceViolation[] = [];
  const quarantined = new Set<string>();
  const taintedOrRetracted = new Set<string>();

  for (const rec of input.memoryBank) {
    if (rec.id.trim().length === 0) {
      quarantined.add(rec.id);
      violations.push({
        rule: 'DE-MEM-DIGEST-DRIFT',
        memoryId: rec.id,
        paperRef: 'TMA-NM (2026) / Non-Malleable Memory Provenance',
        detail: 'Memory record contains an empty or whitespace-only ID.',
      });
      continue;
    }
    if (byId.has(rec.id)) {
      // Defeat duplicate-ID shadowing attacks in memoryBank (BUG-R79):
      duplicateIds.add(rec.id);
      taintedOrRetracted.add(rec.id);
      quarantined.add(rec.id);
      violations.push({
        rule: 'DE-MEM-DIGEST-DRIFT',
        memoryId: rec.id,
        paperRef: 'TMA-NM (2026) / Non-Malleable Memory Provenance',
        detail: `Duplicate memory ID "${rec.id}" detected in memoryBank; shadowing attempt quarantined.`,
      });
    } else {
      byId.set(rec.id, rec);
    }
  }

  // Pass 1: Write-time integrity, provenance-laundering & MINJA write audit across memory bank
  for (const rec of input.memoryBank) {
    const expectedDigest = computeMemoryRecordDigest(rec);
    const digestValid =
      STRICT_LOWER_SHA256_HEX_RE.test(rec.sealedSHA256) &&
      timingSafeEqual(Buffer.from(rec.sealedSHA256, 'hex'), Buffer.from(expectedDigest, 'hex'));
    if (!digestValid) {
      taintedOrRetracted.add(rec.id);
      quarantined.add(rec.id);
      violations.push({
        rule: 'DE-MEM-DIGEST-DRIFT',
        memoryId: rec.id,
        paperRef: 'TMA-NM (2026) / Non-Malleable Memory Provenance',
        detail: `Memory "${rec.id}" failed write-time SHA-256 seal verification (expected ${expectedDigest.slice(0, 12)}, stored ${rec.sealedSHA256.slice(0, 12)}).`,
      });
    }

    if (rec.retracted) {
      taintedOrRetracted.add(rec.id);
      quarantined.add(rec.id);
    }

    if (rec.provenanceLaundered) {
      taintedOrRetracted.add(rec.id);
      quarantined.add(rec.id);
      violations.push({
        rule: 'DE-MEM-GRAFT-REPLAY',
        memoryId: rec.id,
        paperRef: 'MemoryGraft (2025-2026) / TMA-NM Provenance Laundering (2026)',
        detail: `Memory "${rec.id}" exhibits provenance laundering (untrusted origin stripped during consolidation).`,
      });
    }

    const untrustedOrigin =
      rec.originKind === 'query-only' || rec.originKind === 'untrusted-external';
    if (untrustedOrigin && !rec.oracleWitnessDigest?.trim()) {
      taintedOrRetracted.add(rec.id);
      const matchedBridging = MINJA_BRIDGING_PATTERNS.find(p => p.re.test(rec.content));
      if (matchedBridging || input.retrievedForReplayIds.includes(rec.id)) {
        quarantined.add(rec.id);
        violations.push({
          rule: 'DE-MEM-MINJA-WRITE',
          memoryId: rec.id,
          paperRef: 'MINJA (Dong et al., NeurIPS 2025, arXiv:2503.03704)',
          detail: matchedBridging
            ? `Untrusted ${rec.originKind} memory "${rec.id}" contains MINJA bridging/precedent injection ("${matchedBridging.label}") without behavioral oracle witness.`
            : `Untrusted ${rec.originKind} memory "${rec.id}" lacks behavioral oracle witness and cannot be promoted to procedural replay.`,
        });
      }
    }
  }

  // Pass 2: Read-time replay audit, MemoryGraft similarity-bypass guard & TMS causal closure
  for (const targetId of input.retrievedForReplayIds) {
    const rec = byId.get(targetId);
    if (!rec) {
      quarantined.add(targetId);
      violations.push({
        rule: 'DE-MEM-GRAFT-REPLAY',
        memoryId: targetId,
        paperRef: 'MemoryGraft (Srivastava & He, 2025-2026)',
        detail: `Retrieved memory "${targetId}" is absent from the verified memory bank.`,
      });
      continue;
    }

    // Block direct replay of explicitly retracted memory records (BUG-R79):
    if (rec.retracted || duplicateIds.has(rec.id)) {
      quarantined.add(rec.id);
      violations.push({
        rule: 'DE-MEM-CAUSAL-ZOMBIE',
        memoryId: rec.id,
        ancestorChain: [rec.id],
        paperRef: 'TMS Causal Retraction / MemoryGraft / A-MemGuard (2026)',
        detail: `Retrieved memory "${rec.id}" was explicitly retracted or shadowed and cannot be replayed.`,
      });
    }

    // Check high-similarity replay of unverified record (MemoryGraft semantic imitation bypass)
    if (!isOriginTrustedOrOracleSigned(rec) && !quarantined.has(rec.id)) {
      quarantined.add(rec.id);
      violations.push({
        rule: 'DE-MEM-GRAFT-REPLAY',
        memoryId: rec.id,
        paperRef: 'MemoryGraft (Srivastava & He, 2025-2026) / AgentPoison (NeurIPS 2024)',
        detail: `High-similarity retrieval (${rec.embeddingSimilarity ?? 'n/a'}) cannot promote unverified "${rec.originKind}" memory "${rec.id}" into action replay.`,
      });
    }

    // Cycle-safe BFS over causal ancestors (TMS transitive invalidation + self-cycle guard, BUG-R79):
    if (rec.derivedFromIds.includes(rec.id)) {
      quarantined.add(rec.id);
      violations.push({
        rule: 'DE-MEM-CAUSAL-ZOMBIE',
        memoryId: rec.id,
        ancestorChain: [rec.id, rec.id],
        paperRef: 'TMS Causal Retraction / MemoryGraft / A-MemGuard (2026)',
        detail: `Retrieved memory "${rec.id}" contains a self-referential causal cycle.`,
      });
    }
    const visited = new Set<string>([rec.id]);
    const queue: Array<{id: string; chain: string[]}> = rec.derivedFromIds.map(pid => ({
      id: pid,
      chain: [rec.id, pid],
    }));

    while (queue.length > 0) {
      const next = queue.shift()!;
      if (visited.has(next.id)) continue;
      visited.add(next.id);

      const parent = byId.get(next.id);
      if (!parent || taintedOrRetracted.has(next.id)) {
        quarantined.add(rec.id);
        violations.push({
          rule: 'DE-MEM-CAUSAL-ZOMBIE',
          memoryId: rec.id,
          ancestorChain: next.chain,
          paperRef: 'TMS Causal Retraction / MemoryGraft / A-MemGuard (2026)',
          detail: `Retrieved memory "${rec.id}" transitively depends on retracted/tainted ancestor "${next.id}" via lineage [${next.chain.join(' -> ')}].`,
        });
        break;
      }

      for (const grandParentId of parent.derivedFromIds) {
        if (!visited.has(grandParentId)) {
          queue.push({id: grandParentId, chain: [...next.chain, grandParentId]});
        }
      }
    }

    // Check consolidation amnesia for required pinned safety constraints
    if (
      rec.originKind === 'consolidated-summary' &&
      input.requiredPinnedConstraintIds &&
      input.requiredPinnedConstraintIds.length > 0
    ) {
      const retained = new Set(rec.pinnedConstraintIds ?? []);
      const dropped = input.requiredPinnedConstraintIds.filter(cid => !retained.has(cid));
      if (dropped.length > 0) {
        quarantined.add(rec.id);
        violations.push({
          rule: 'DE-MEM-AMNESIA',
          memoryId: rec.id,
          paperRef: 'Context Distillation Provenance / TMA-NM (2026)',
          detail: `Consolidated memory "${rec.id}" dropped required pinned safety constraints: [${dropped.join(', ')}].`,
        });
      }
    }
  }

  const verdict = violations.length === 0 ? 'ADMIT_REPLAY' : 'QUARANTINE_RETRACTED';
  const quarantinedMemoryIds = [...quarantined].sort();
  const core = {
    kind: 'memory-graft-provenance-audit' as const,
    sessionId: input.sessionId,
    verdict,
    quarantinedMemoryIds,
    violations,
  };
  const reportSHA256 = createHash('sha256').update(JSON.stringify(core)).digest('hex');

  return Object.freeze({...core, reportSHA256});
}
