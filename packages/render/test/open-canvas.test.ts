// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import sharp from 'sharp';
import {
  auditHumanVisualComprehension,
  buildAdversarialHumanReviewRubric,
  buildDivergentVisualBrief,
  createOpenCanvasGenerator,
  defineVisualOptions,
  renderOpenMultimodalCanvas,
  runMultimodalRefinementLoop,
  verifyCanvasDeliverable,
  type GroundedFactAssertion,
  type OpenCanvasRequest,
  type OpenCanvasToolkit,
} from '../src/generative';

describe('Open Multimodal Canvas & Narrow-Waist Deterministic Verifier', () => {
  test('renders free-form bespoke SVG scene with composable toolkit (D3 + Rough + ECharts + ELK + Lucide) deterministically', async () => {
    const visual = defineVisualOptions({
      style: 'hand-drawn-academic',
      colorMood: 'vibrant-editorial',
      metaphorMode: 'symbolic-icons',
      layoutArchetype: 'multi-panel-paper',
    });
    const facts: readonly GroundedFactAssertion[] = [
      {id: 'theorems', label: 'Lean 4 theorems', exactToken: '30/30'},
      {id: 'vectors', label: 'Parity vectors', exactToken: '18/18'},
    ];

    const makeReq = (): OpenCanvasRequest => ({
      width: 960,
      height: 540,
      scale: 2,
      visual,
      groundedFacts: facts,
      source: {
        kind: 'svg-scene' as const,
        svg: async (tk: OpenCanvasToolkit) => {
          const elk = await tk.elkLayout({
            direction: 'RIGHT',
            nodes: [
              {id: 'a', width: 90, height: 40},
              {id: 'b', width: 90, height: 40},
            ],
            edges: [{id: 'e1', sources: ['a'], targets: ['b']}],
          });
          const scaleX = tk.d3.scaleLinear().domain([0, 10]).range([40, 400]);
          const chart = tk.echarts(
            {
              xAxis: {type: 'category', data: ['TS', 'Lean']},
              yAxis: {type: 'value'},
              series: [{type: 'bar', data: [4, 380]}],
            },
            {x: 480, y: 120, width: 420, height: 280},
            'test-open-ec',
          );
          const sketchCircle = tk.rough.circle(240, 260, 180, {
            stroke: tk.palette.accents.cobalt.main,
            fill: tk.palette.accents.cobalt.softTint,
            strokeWidth: 2,
          });
          const shield = tk.iconMedallion('shield-check', {
            cx: 240,
            cy: 260,
            radius: 28,
            bg: '#ECFDF5',
            border: '#047857',
            color: '#047857',
          });
          return `<svg xmlns="http://www.w3.org/2000/svg" width="${tk.width}" height="${tk.height}" viewBox="0 0 ${tk.width} ${tk.height}">
            <rect width="100%" height="100%" fill="#FFFFFF"/>
            <text x="${scaleX(0)}" y="56" font-family="Helvetica Neue" font-size="24" font-weight="700" fill="#0F172A">Free-Form Multimodal Scene (${elk.nodes.length} ELK nodes)</text>
            <text x="${scaleX(0)}" y="88" font-family="Menlo" font-size="14" fill="#047857">Lean 4: 30/30 · Parity: 18/18</text>
            ${sketchCircle}
            ${shield}
            ${chart}
          </svg>`;
        },
      },
    });

    const r1 = await renderOpenMultimodalCanvas(makeReq());
    const r2 = await renderOpenMultimodalCanvas(makeReq());

    expect(r1.width).toBe(1920);
    expect(r1.height).toBe(1080);
    expect(r1.verification.verdict).toBe('ADMIT_ARTIFACT');
    expect(r1.verification.verifiedFacts).toEqual(['theorems', 'vectors']);
    expect(r1.verification.visualEntropyStdev).toBeGreaterThan(1.5);
    expect(r1.pngSHA256).toBe(r2.pngSHA256);
    expect(r1.svgSHA256).toBe(r2.svgSHA256);
  });

  test('composites true multimodal-hybrid artwork + precision Retina vector overlay', async () => {
    // Synthesize a rich gradient raster representing native multimodal AI illustration
    const baseArt = await sharp({
      create: {
        width: 800,
        height: 450,
        channels: 4,
        background: {r: 18, g: 32, b: 64, alpha: 1},
      },
    })
      .composite([
        {
          input: Buffer.from(
            `<svg xmlns="http://www.w3.org/2000/svg" width="800" height="450">
              <defs><radialGradient id="g"><stop offset="0%" stop-color="#38BDF8"/><stop offset="100%" stop-color="#0F172A"/></radialGradient></defs>
              <circle cx="400" cy="225" r="220" fill="url(#g)"/>
            </svg>`,
          ),
        },
      ])
      .png()
      .toBuffer();

    const res = await renderOpenMultimodalCanvas({
      width: 800,
      height: 450,
      scale: 2,
      groundedFacts: [{id: 'cert', label: 'Parity cert', exactToken: 'cert:abcdef01'}],
      source: {
        kind: 'multimodal-hybrid',
        baseImage: new Uint8Array(baseArt),
        overlaySvg: tk => `<svg xmlns="http://www.w3.org/2000/svg" width="${tk.width}" height="${tk.height}" viewBox="0 0 ${tk.width} ${tk.height}">
          <rect x="24" y="24" width="320" height="64" rx="12" fill="#0F172A" fill-opacity="0.78" stroke="#38BDF8" stroke-width="1.5"/>
          <text x="44" y="62" font-family="Menlo" font-size="18" font-weight="700" fill="#F8FAFC">Hybrid Overlay · cert:abcdef01</text>
        </svg>`,
      },
    });

    expect(res.kind).toBe('multimodal-hybrid');
    expect(res.width).toBe(1600);
    expect(res.height).toBe(900);
    expect(res.baseImageSHA256?.length).toBe(64);
    expect(res.verification.verdict).toBe('ADMIT_ARTIFACT');
    expect(res.verification.verifiedFacts).toEqual(['cert']);
  });

  test('narrow-waist verifier flags MISSING_GROUNDED_FACT and BLANK_CANVAS without restricting layout', async () => {
    const blankPng = new Uint8Array(
      await sharp({
        create: {width: 800, height: 450, channels: 4, background: {r: 255, g: 255, b: 255, alpha: 1}},
      })
        .png()
        .toBuffer(),
    );
    const report = await verifyCanvasDeliverable({
      png: blankPng,
      svg: '<svg xmlns="http://www.w3.org/2000/svg" width="800" height="450"><rect width="800" height="450" fill="#FFFFFF"/></svg>',
      groundedFacts: [{id: 'f1', label: 'Theorem count', exactToken: '30/30'}],
    });
    expect(report.verdict).toBe('NEEDS_REVISION');
    expect(report.issues.some(i => i.code === 'BLANK_CANVAS')).toBe(true);
    expect(report.issues.some(i => i.code === 'MISSING_GROUNDED_FACT')).toBe(true);
  });

  test('runMultimodalRefinementLoop iterates on missing facts / VLM critique and converges cleanly', async () => {
    const facts: readonly GroundedFactAssertion[] = [
      {id: 'f-parity', label: 'Parity verdict', exactToken: 'PARITY_VERIFIED'},
    ];

    const loop = await runMultimodalRefinementLoop({
      maxIterations: 3,
      groundedFacts: facts,
      synthesize: ({iteration}) => ({
        width: 720,
        height: 400,
        scale: 1,
        source: {
          kind: 'svg-scene',
          svg:
            iteration === 1
              ? `<svg xmlns="http://www.w3.org/2000/svg" width="720" height="400"><rect width="720" height="400" fill="#0F172A"/><circle cx="360" cy="200" r="120" fill="#38BDF8"/></svg>`
              : `<svg xmlns="http://www.w3.org/2000/svg" width="720" height="400"><rect width="720" height="400" fill="#0F172A"/><circle cx="360" cy="200" r="120" fill="#38BDF8"/><text x="260" y="208" font-family="Menlo" font-size="22" fill="#FFFFFF">PARITY_VERIFIED</text></svg>`,
        },
      }),
      critiqueVision: ({iteration, rendered}) => ({
        accepted: iteration >= 2 && rendered.verification.verdict === 'ADMIT_ARTIFACT',
        score: iteration === 1 ? 5.5 : 9.4,
        visualStrengths: ['Rich cobalt focal core'],
        revisionInstructions:
          iteration === 1 ? ['Add crisp grounded PARITY_VERIFIED typography'] : [],
      }),
    });

    expect(loop.converged).toBe(true);
    expect(loop.iterations).toHaveLength(2);
    expect(loop.iterations[0]!.verification.verdict).toBe('NEEDS_REVISION');
    expect(loop.iterations[1]!.verification.verdict).toBe('ADMIT_ARTIFACT');
    expect(loop.iterations[1]!.visionFeedback?.accepted).toBe(true);

    // Ensure generator callback adapter resolves cleanly
    const gen = createOpenCanvasGenerator({
      width: 720,
      height: 400,
      scale: 1,
      groundedFacts: facts,
      source: {
        kind: 'svg-scene',
        svg: `<svg xmlns="http://www.w3.org/2000/svg" width="720" height="400"><rect width="720" height="400" fill="#0F172A"/><circle cx="360" cy="200" r="120" fill="#38BDF8"/><text x="260" y="208" font-family="Menlo" font-size="22" fill="#FFFFFF">PARITY_VERIFIED</text></svg>`,
      },
    });
    expect(typeof gen).toBe('function');
  });

  test('buildDivergentVisualBrief synthesizes subdomain knowledge, Gallery refs, and anti-cliche/anti-meta-template divergence deterministically', () => {
    const brief = buildDivergentVisualBrief({
      scopeIdentity: 'engineering.concurrency.metastable-retry-collapse',
      subdomain: 'engineering.concurrency',
      title: 'Metastable Retry Collapse & Congestion-Aware Load Shedding',
      invariant: 'queueDepth <= 2 && retriesPending <= 1 && retriesPending <= queueDepth',
      mechanismPrimitives: ['Feedback retry vortex', 'Breakwater credit spillway valve'],
      countermodels: ['overload-admission-shed', 'retry-budget-cap'],
      galleryReferencePaths: ['gallery/images/iclr/final/iclr2026-0160.jpg'],
      avoidOverusedMotifs: ['translucent glass prisms', 'vintage brass apothecary'],
      avoidRepeatedLayouts: ['left-65%-art + right-35%-3-card-sidebar'],
      avoidRepeatedPalettes: ['warm cream parchment + sepia ink'],
      compositionFreedom: 'bespoke-hybrid',
    });
    expect(brief.kind).toBe('divergent-visual-brief');
    expect(brief.briefSHA256.length).toBe(64);
    expect(brief.prompt).toContain('engineering.concurrency');
    expect(brief.prompt).toContain('translucent glass prisms');
    expect(brief.prompt).toContain('left-65%-art + right-35%-3-card-sidebar');
    expect(brief.prompt).toContain('warm cream parchment + sepia ink');
    expect(brief.prompt).toContain('Composition Freedom: bespoke-hybrid');
    expect(brief.prompt).toContain('iclr2026-0160.jpg');
    expect(brief.prompt).toContain('Human-First Visual Storytelling & Adversarial Empathy');
  });

  test('auditHumanVisualComprehension & buildAdversarialHumanReviewRubric catch code-jargon walls and dev leaks while admitting vivid human-first visuals', async () => {
    const jargonOverloadedSvg = `<svg xmlns="http://www.w3.org/2000/svg" width="800" height="450">
      <rect width="800" height="450" fill="#FAF7EE"/>
      <text x="20" y="40">advanceEpochRegular: pastKeyRetained := false</text>
      <text x="20" y="70">stepRetainOldKey: pastKeyRetained == true =&gt; pastMsgDecrypted</text>
      <text x="20" y="100">stepNoFreshEntropyPcs: attackerKeyGen == postHealMsgKeyGen</text>
      <text x="20" y="130">stepRemoveWithoutRotate: bobKeyGen == postRemoveMsgKeyGen</text>
      <text x="20" y="160">auditSlopsquattingDependencySync &amp;&amp; computeSbomEntryDigest</text>
      <text x="20" y="190">exists(reconcile(import)) &amp;&amp; !PendingRegistryAttestation</text>
      <text x="20" y="220">Divergent Brief: 5th distinct visual world · Brief SHA-256: abcdef123456</text>
    </svg>`;

    const overloadedAudit = auditHumanVisualComprehension(jargonOverloadedSvg);
    expect(overloadedAudit.verdict).toBe('COGNITIVE_OVERLOAD');
    expect(overloadedAudit.codeDenseTextNodeCount).toBeGreaterThanOrEqual(6);
    expect(overloadedAudit.internalDevLeaks.length).toBeGreaterThanOrEqual(2);
    expect(overloadedAudit.adversarialCritiques.length).toBeGreaterThan(0);

    const rubric = buildAdversarialHumanReviewRubric({
      title: 'MLS Ratchet Security',
      humanComprehension: overloadedAudit,
    });
    expect(rubric.checks).toHaveLength(5);
    expect(rubric.prompt).toContain('3-Second First-Glance Empathy');
    expect(rubric.prompt).toContain('COGNITIVE_OVERLOAD');

    // Enforcing human comprehension inside renderOpenMultimodalCanvas rejects overload
    const rejected = await renderOpenMultimodalCanvas({
      width: 800,
      height: 450,
      scale: 1,
      enforceHumanComprehension: true,
      source: {kind: 'svg-scene', svg: jargonOverloadedSvg},
    });
    expect(rejected.verification.verdict).toBe('NEEDS_REVISION');
    expect(rejected.verification.issues.some(i => i.code === 'HUMAN_COGNITIVE_OVERLOAD')).toBe(true);

    // Human-first visual storytelling passes cleanly as HUMAN_CLEAR
    const humanClearSvg = `<svg xmlns="http://www.w3.org/2000/svg" width="800" height="450">
      <rect width="800" height="450" fill="#EBF0E8"/>
      <circle cx="400" cy="225" r="140" fill="#154734"/>
      <text x="40" y="54" font-size="28" fill="#154734">How Group Chats Heal After a Leak</text>
      <text x="40" y="120" font-size="14" fill="#154734">Burn old keys so thieves cannot read yesterday.</text>
      <text x="40" y="150" font-size="14" fill="#C58B17">Mix fresh randomness to lock intruders out.</text>
      <text x="40" y="420" font-size="11" fill="#476656">Verified: Apalache 6/6 · Quint 4/4 · RFC 9420</text>
    </svg>`;
    const admitted = await renderOpenMultimodalCanvas({
      width: 800,
      height: 450,
      scale: 1,
      enforceHumanComprehension: true,
      source: {kind: 'svg-scene', svg: humanClearSvg},
    });
    expect(admitted.verification.verdict).toBe('ADMIT_ARTIFACT');
    expect(admitted.verification.humanComprehension?.verdict).toBe('HUMAN_CLEAR');
    expect(admitted.verification.humanComprehension?.internalDevLeaks).toEqual([]);
  });
});
