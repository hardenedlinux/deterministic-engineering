// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {afterAll, describe, expect, test} from 'bun:test';
import {mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync, writeFileSync} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {resolveSafeFontSourceUrl} from '../src/export';
import {
  assertSafeGalleryRepoUrl,
  loadGalleryFromDir,
  materializeReferenceImages,
  syncGalleryIndex,
} from '../src/gallery/sync';
import type {ReferencePack} from '../src/gallery/types';
import {loadStyleGrammar, saveStyleGrammar} from '../src/generative/cache';
import {defineRenderGalleryProfile} from '../src/generative/dispatch';
import {defineStyleGrammar} from '../src/generative/pipeline';
import type {StyleGrammarInput} from '../src/generative/types';

const WORK_DIR = mkdtempSync(path.join(os.tmpdir(), 'render-redteam-'));

afterAll(() => {
  rmSync(WORK_DIR, {recursive: true, force: true});
});

const SAMPLE_GRAMMAR_INPUT: StyleGrammarInput = {
  name: 'redteam-clean-grammar',
  sourceProfile: {
    venues: ['iclr'],
    pattern: 'architecture',
    representativeRefIds: ['iclr2026-0175'],
  },
  layoutStructure: {
    organization: 'Two-zone horizontal flow',
    panelCount: 2,
    flowDirection: 'left-to-right',
    aspectRatio: '16:9',
    whitespaceStrategy: 'Generous outer margins',
  },
  visualMetaphor: 'Layered architectural blueprint',
  typography: {
    hierarchy: 'Bold sans-serif headers',
    labelStyle: 'Short horizontal labels',
    calloutStyle: 'Compact pill badges',
  },
  colorPalette: {
    background: '#FAFBFD',
    primaryAccent: '#2B4C7E',
    secondaryAccent: '#1E7F74',
    neutralSurface: '#F1F5F9',
    warningOrGapAccent: '#D97706',
    restraintRule: 'Maximum 3 chromatic hues',
  },
  elements: {
    containerStyle: 'Rounded cards',
    connectorStyle: 'Orthogonal arrows',
    iconStyle: 'Minimal flat icons',
    focalHighlight: 'Bold indigo border',
  },
  negativeConstraints: ['No 3D glossy gradients.'],
  rationale: 'Restrained academic figure layout.',
};

describe('packages/render Red-Team security hardening (BUG-R38 / BUG-R39 / BUG-R40)', () => {
  test('BUG-R38: gallery/sync.ts blocks git ext:: RCE, flag injection, credential URLs, and symlink escape', async () => {
    // 1. Repo URL validation
    expect(assertSafeGalleryRepoUrl('https://github.com/org/repo.git')).toBe('https://github.com/org/repo.git');
    expect(() => assertSafeGalleryRepoUrl('ext::/usr/bin/id')).toThrow(/Git remote helper protocol blocked/);
    expect(() => assertSafeGalleryRepoUrl('ext::sh -c id% >&2')).toThrow(/Unsafe gallery repoUrl/);
    expect(() => assertSafeGalleryRepoUrl('fd::0')).toThrow(/Git remote helper protocol blocked/);
    expect(() => assertSafeGalleryRepoUrl('--upload-pack=touch /tmp/pwn')).toThrow(/option injection/);
    expect(() => assertSafeGalleryRepoUrl('https://ghp_secret@github.com/org/repo.git')).toThrow(/credentials or tokens/);
    expect(() => assertSafeGalleryRepoUrl('https://user:pass@example.com/repo.git')).toThrow(/credentials or tokens/);

    await expect(
      syncGalleryIndex({
        targetDir: path.join(WORK_DIR, 'sync-evil'),
        repoUrl: 'ext::/usr/bin/id',
        commit: 'a'.repeat(40),
      }),
    ).rejects.toThrow(/Git remote helper protocol blocked/);

    // 2. loadGalleryFromDir rejects symlinked forge/data/figures.json
    const outsideSecret = path.join(WORK_DIR, 'outside-secret.json');
    writeFileSync(outsideSecret, '[]', 'utf8');
    const badGallery = path.join(WORK_DIR, 'sym-gallery');
    mkdirSync(path.join(badGallery, 'forge', 'data'), {recursive: true});
    symlinkSync(outsideSecret, path.join(badGallery, 'forge', 'data', 'figures.json'));
    writeFileSync(path.join(badGallery, 'forge', 'data', 'ids.json'), '[]', 'utf8');
    writeFileSync(
      path.join(badGallery, 'forge', 'data', 'bm25.json'),
      JSON.stringify({idf: {}, avgdl: 1, k1: 1.5, b: 0.75, docs: []}),
      'utf8',
    );
    await expect(loadGalleryFromDir(badGallery)).rejects.toThrow(/regular non-symlink file/);

    // 3. materializeReferenceImages rejects symlinked image & leading-dash image path
    const imgDir = path.join(WORK_DIR, 'img-gallery');
    mkdirSync(path.join(imgDir, 'images'), {recursive: true});
    const hostSecret = path.join(WORK_DIR, 'host-secret.txt');
    writeFileSync(hostSecret, 'TOP-SECRET', 'utf8');
    symlinkSync(hostSecret, path.join(imgDir, 'images', 'escape.png'));

    const mkPack = (imagePath: string): ReferencePack =>
      ({
        query: {purpose: 'architecture', keywords: [], limit: 1},
        provenance: {galleryRoot: imgDir},
        items: [
          {
            rank: 1,
            score: 1,
            figure: {
              id: 'evil-1',
              venue: 'iclr',
              year: 2026,
              title: 'Evil',
              authors: ['A'],
              pattern: 'architecture',
              image: imagePath,
              paper: 'https://example.com',
              pdf_source: 'https://example.com/p.pdf',
              w: 100,
              h: 100,
              score: 50,
              tier: 'oral',
            },
            attribution: {
              id: 'evil-1',
              title: 'Evil',
              venue: 'iclr',
              year: 2026,
              paper: 'https://example.com',
              licenseClass: 'permissive',
              useMode: 'style-reference-only',
            },
          },
        ],
      }) as unknown as ReferencePack;

    await expect(materializeReferenceImages(imgDir, mkPack('images/escape.png'))).rejects.toThrow(
      /regular non-symlink file/,
    );
    await expect(materializeReferenceImages(imgDir, mkPack('-leading-dash.png'))).rejects.toThrow(
      /starting with '-'/,
    );
  });

  test('BUG-R39: generative/cache.ts refuses symlinked cache dir/file and writes atomically', () => {
    const grammar = defineStyleGrammar(SAMPLE_GRAMMAR_INPUT);
    const cacheDir = path.join(WORK_DIR, 'grammar-cache');
    const savedPath = saveStyleGrammar(cacheDir, 'clean-key', grammar);
    expect(readdirSync(cacheDir)).toEqual(['clean-key.grammar.json']);
    expect(loadStyleGrammar(cacheDir, 'clean-key')?.grammarSHA256).toBe(grammar.grammarSHA256);

    // Symlinked target file MUST be rejected on both save and load
    const victimFile = path.join(WORK_DIR, 'victim-grammar.json');
    writeFileSync(victimFile, 'DO-NOT-TOUCH', 'utf8');
    const symTarget = path.join(cacheDir, 'sym-key.grammar.json');
    symlinkSync(victimFile, symTarget);
    expect(() => saveStyleGrammar(cacheDir, 'sym-key', grammar)).toThrow(/Refusing symlinked/);
    expect(() => loadStyleGrammar(cacheDir, 'sym-key')).toThrow(/Refusing symlinked/);

    // Symlinked cache directory MUST be rejected
    const symDir = path.join(WORK_DIR, 'sym-cache-dir');
    symlinkSync(cacheDir, symDir);
    expect(() => saveStyleGrammar(symDir, 'other', grammar)).toThrow(/Refusing symlinked/);
    expect(savedPath.endsWith('clean-key.grammar.json')).toBe(true);
  });

  test('BUG-R40: export.ts blocks arbitrary file read in font source and dispatch.ts rejects unsafe/credential repoUrl', () => {
    // Legitimate @fontsource .woff2 resolves cleanly
    const legitUrl = resolveSafeFontSourceUrl('@fontsource/inter/files/inter-latin-400-normal.woff2');
    expect(legitUrl.protocol).toBe('file:');
    expect(legitUrl.pathname.endsWith('.woff2')).toBe(true);

    // Arbitrary file reads & traversal MUST fail closed
    expect(() => resolveSafeFontSourceUrl('file:///etc/passwd')).toThrow(/Unsafe declared font source/);
    expect(() => resolveSafeFontSourceUrl('../../../../etc/passwd')).toThrow(/Unsafe declared font source/);
    expect(() => resolveSafeFontSourceUrl('@fontsource/inter/package.json')).toThrow(/Unsafe declared font source/);
    expect(() => resolveSafeFontSourceUrl('@fontsource/inter/files/../../etc/passwd.woff2')).toThrow(
      /Unsafe declared font source/,
    );

    // RenderGalleryProfileSchema MUST reject ext:: and credential-bearing URLs
    const baseProfile = {
      moduleId: 'demo-mod',
      presets: [{id: 'p1', label: 'Preset 1'}],
    };
    expect(() =>
      defineRenderGalleryProfile({
        ...baseProfile,
        gallerySource: {repoUrl: 'ext::sh -c id'},
      }),
    ).toThrow();
    expect(() =>
      defineRenderGalleryProfile({
        ...baseProfile,
        gallerySource: {repoUrl: 'https://ghp_leak@github.com/org/repo.git'},
      }),
    ).toThrow();
  });
});
