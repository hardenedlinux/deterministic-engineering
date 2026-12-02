// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {spawnSync} from 'node:child_process';
import {resolve} from 'node:path';
import {
  CANONICAL_FRONTIER_PARITY_VECTORS,
  evaluateCrossLayerParityMatrix,
  FRONTIER_LEAN_THEOREMS,
  runFourLayerFrontierParity,
  runFrontierCrossLayerParityCli,
  runTypeScriptLayer,
  type LayerVectorOutcome,
} from '../src/frontier-cross-layer-parity.ts';

describe('R10/R12/R14/R16 Eight-Pillar Four-Layer Cross-Stack Executable Parity Harness (Quint <-> Gerbil :gerbil-ascent <-> TypeScript <-> Lean 4.34.0)', () => {
  test('live 4-layer execution proves 100% bit-for-bit ADMIT/REFUSE and 8-pillar parity across all 21 canonical vectors', () => {
    const report = runFourLayerFrontierParity();

    expect(report.verdict).toBe('PARITY_VERIFIED');
    expect(report.vectorCount).toBe(21);
    expect(report.mismatches).toEqual([]);

    // Layer 1: Quint executable specs (8 specs, 49 executable witnesses)
    expect(report.quintSummary.status).toBe('Verified');
    expect(report.quintSummary.specCount).toBe(8);
    expect(report.quintSummary.totalWitnessesPassed).toBe(49);

    // Layer 4: Lean 4.34.0 zero-sorry mechanized kernel oracle (34/34 theorems)
    expect(report.leanAxiomSummary.status).toBe('Proven');
    expect(report.leanAxiomSummary.verifiedTheoremCount).toBe(FRONTIER_LEAN_THEOREMS.length);
    expect(report.leanAxiomSummary.expectedTheoremCount).toBe(34);
    expect(report.leanAxiomSummary.proofCertificateDigest?.length).toBe(64);

    // Every canonical vector agreed across all 4 layers and all 8 pillars (R1, R2, R3, R4, R6, R11, R13, R15)
    expect(report.perVector.length).toBe(CANONICAL_FRONTIER_PARITY_VECTORS.length);
    for (const row of report.perVector) {
      expect(row.parityAgreed).toBe(true);
      expect(row.quintWitnessVerified).toBe(true);
      expect(row.typescript.verdict).toBe(row.expected);
      expect(row.gerbilAscent?.verdict).toBe(row.expected);
      expect(row.lean4?.verdict).toBe(row.expected);
      expect(row.typescript.pillars).toEqual(row.gerbilAscent?.pillars);
      expect(row.typescript.pillars).toEqual(row.lean4?.pillars);
    }

    // Verify exact split: 2 ADMIT baselines (v01, v02) + 19 REFUSE adversarial vectors (incl. R11, R13, R15)
    const admitted = report.perVector.filter(v => v.expected === 'ADMIT').map(v => v.vectorId);
    expect(admitted).toEqual(['v01-clean-all-eight', 'v02-r1-clean-abstention']);
    expect(report.parityCertificateSHA256.length).toBe(64);
  }, 45_000);

  test('fail-closed drift detector flags PARITY_DRIFT_DETECTED when any single layer disagrees on verdict or pillar', () => {
    const vectors = CANONICAL_FRONTIER_PARITY_VECTORS.slice(0, 3);
    const tsResult = runTypeScriptLayer(vectors);
    const cleanOutcomes: LayerVectorOutcome[] = tsResult.outcomes.map(o => ({
      ...o,
      pillars: {...o.pillars},
    }));

    // Inject synthetic drift into Gerbil layer on v03 (falsely admitting false-premise sycophancy!)
    const driftedAscent: LayerVectorOutcome[] = cleanOutcomes.map(o =>
      o.vectorId === 'v03-r1-false-premise-sycophancy'
        ? {...o, verdict: 'ADMIT', pillars: {...o.pillars, R1: true}}
        : o,
    );

    const report = evaluateCrossLayerParityMatrix({
      vectors,
      tsResult,
      ascentResult: {kind: 'Verified', data: driftedAscent, durationMs: 1},
      leanResult: {
        kind: 'Verified',
        data: {
          outcomes: cleanOutcomes,
          axiomAudit: {
            kind: 'Proven',
            theoremAxioms: Object.fromEntries(FRONTIER_LEAN_THEOREMS.map(t => [t, ['propext']])),
            proofCertificateDigest: 'd'.repeat(64),
          },
        },
        durationMs: 1,
      },
      quintResult: {
        kind: 'Verified',
        data: [
          {
            specId: 'R1',
            filePath: 'EpistemicAnswerCalibration.qnt',
            passedTests: [
              'validCalibratedAnswerTest',
              'cotDoubtForcesAbstentionTest',
              'falsePremiseSycophancyViolatesTest',
            ],
            totalPassing: 3,
            ok: true,
          },
        ],
        durationMs: 1,
      },
    });

    expect(report.verdict).toBe('PARITY_DRIFT_DETECTED');
    expect(report.mismatches.length).toBeGreaterThanOrEqual(2);
    expect(
      report.mismatches.some(
        m => m.vectorId === 'v03-r1-false-premise-sycophancy' && m.field === 'verdict',
      ),
    ).toBe(true);
    expect(
      report.mismatches.some(
        m => m.vectorId === 'v03-r1-false-premise-sycophancy' && m.field === 'R1',
      ),
    ).toBe(true);
  });

  test('fails closed with explicit epistemic PENDING_METHOD when an external formal toolchain binary is missing', () => {
    const report = runFourLayerFrontierParity({
      vectors: CANONICAL_FRONTIER_PARITY_VECTORS.slice(0, 1),
      gerbilBinary: 'missing-gerbil-binary-r10',
      lakeBinary: 'missing-lake-binary-r10',
      quintBinary: 'missing-quint-binary-r10',
    });
    expect(report.verdict).toBe('PENDING_METHOD');
    expect(report.leanAxiomSummary.status).toBe('PendingMethod');
    expect(report.quintSummary.status).toBe('PendingMethod');
  }, 10_000);

  test('standalone CLI `--json` exits 0 and emits valid SHA-256 parity certificate', () => {
    const cliPath = resolve(import.meta.dir, '../src/frontier-cross-layer-parity.ts');
    const proc = spawnSync('bun', [cliPath, '--json'], {
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024,
    });
    expect(proc.status).toBe(0);
    const parsed = JSON.parse(proc.stdout) as {
      verdict: string;
      vectorCount: number;
      mismatches: unknown[];
      parityCertificateSHA256: string;
    };
    expect(parsed.verdict).toBe('PARITY_VERIFIED');
    expect(parsed.vectorCount).toBe(21);
    expect(parsed.mismatches).toEqual([]);
    expect(parsed.parityCertificateSHA256.length).toBe(64);

    const help = runFrontierCrossLayerParityCli(['--help']);
    expect(help.exitCode).toBe(0);
    expect(help.output).toContain('Usage:');
  }, 45_000);
});
