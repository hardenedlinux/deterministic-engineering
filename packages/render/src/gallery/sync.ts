// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

import {execFile} from 'node:child_process';
import {existsSync, lstatSync, mkdirSync, readFileSync, realpathSync} from 'node:fs';
import path from 'node:path';
import {promisify} from 'node:util';
import {deepFreeze} from '../immutable';
import {digest, relativeSource} from '../source/catalog';
import {buildGalleryIndex} from './retrieval';
import type {GalleryIndex, ReferenceAttribution, ReferencePack} from './types';

const execFileAsync = promisify(execFile);

export const DEFAULT_GALLERY_SOURCE = Object.freeze({
  repoUrl: 'https://github.com/qwdwqfwq/topconf-paper-figure-gallery.git',
  commit: '52f0bb05681c49798af2d05795b029023827fcae',
});

const INDEX_REQUIRED_FILES = [
  'forge/data/figures.json',
  'forge/data/ids.json',
  'forge/data/bm25.json',
] as const;

const INDEX_OPTIONAL_FILES = [
  'forge/data/manifest.json',
  'LICENSE',
  'IMAGES_POLICY.md',
  'NOTICE.md',
] as const;

const EMBEDDING_FILES = [
  'forge/data/image_emb.bin',
  'forge/data/text_emb.bin',
] as const;

const COMMIT_HEX_RE = /^[0-9a-f]{40}$/i;

function assertValidCommit(commit: string): string {
  if (!COMMIT_HEX_RE.test(commit)) {
    throw new Error(`Expected a full 40-char pinned Git commit SHA, got: ${commit}`);
  }
  return commit.toLowerCase();
}

/**
 * Fail-closed Git repoUrl validation (BUG-R38 / BUG-R40):
 * Blocks option injection (`-...`), Git remote helper RCE (`ext::`, `fd::`, `::`),
 * control characters, and credential-bearing HTTP(S) URLs (`https://user:pass@...`).
 */
export function assertSafeGalleryRepoUrl(repoUrl: string): string {
  if (typeof repoUrl !== 'string' || repoUrl.length === 0) {
    throw new Error('Gallery repoUrl must be a non-empty string');
  }
  if (/[\x00-\x1f\x7f\s]/.test(repoUrl) || repoUrl.startsWith('-')) {
    throw new Error(`Unsafe gallery repoUrl (option injection or control chars blocked): ${repoUrl}`);
  }
  if (repoUrl.includes('::')) {
    throw new Error(`Unsafe gallery repoUrl (Git remote helper protocol blocked): ${repoUrl}`);
  }
  if (/^https?:\/\//i.test(repoUrl)) {
    let parsed: URL;
    try {
      parsed = new URL(repoUrl);
    } catch {
      throw new Error(`Malformed gallery repoUrl: ${repoUrl}`);
    }
    if (parsed.username || parsed.password) {
      throw new Error('Gallery repoUrl must not embed credentials or tokens');
    }
    return repoUrl;
  }
  if (/^ssh:\/\//i.test(repoUrl) || /^git@[A-Za-z0-9._-]+:[A-Za-z0-9._/-]+$/.test(repoUrl) || /^file:\/\//i.test(repoUrl)) {
    return repoUrl;
  }
  if (/^[a-z][a-z0-9+.-]*:/i.test(repoUrl)) {
    throw new Error(`Disallowed gallery repoUrl scheme: ${repoUrl}`);
  }
  return repoUrl;
}

function assertContainedRegularFile(rootDir: string, relPath: string): string {
  if (!relPath || relPath.startsWith('-') || relPath.includes('\0') || relPath.includes('\\')) {
    throw new Error(`Unsafe gallery relative file path: ${relPath}`);
  }
  const realRoot = realpathSync(rootDir);
  const full = path.resolve(realRoot, relPath);
  if (!full.startsWith(realRoot + path.sep)) {
    throw new Error(`Gallery path escapes root: ${relPath}`);
  }
  const st = lstatSync(full);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Gallery file must be a regular non-symlink file: ${relPath}`);
  }
  const realFull = realpathSync(full);
  if (!realFull.startsWith(realRoot + path.sep)) {
    throw new Error(`Gallery realpath escapes root: ${relPath}`);
  }
  return realFull;
}

const AMBIENT_GIT_REPO_ENV_VARS = [
  'GIT_DIR',
  'GIT_WORK_TREE',
  'GIT_INDEX_FILE',
  'GIT_COMMON_DIR',
  'GIT_OBJECT_DIRECTORY',
  'GIT_ALTERNATE_OBJECT_DIRECTORIES',
  'GIT_PREFIX',
  'GIT_SUPER_PREFIX',
] as const;

function sanitizedGitEnv(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {...process.env, GIT_TERMINAL_PROMPT: '0', ...extra};
  for (const key of AMBIENT_GIT_REPO_ENV_VARS) {
    delete env[key];
  }
  return env;
}

async function runGit(cwd: string, args: readonly string[]): Promise<string> {
  try {
    const {stdout} = await execFileAsync('git', ['-c', 'protocol.ext.allow=never', ...args], {
      cwd,
      maxBuffer: 16 * 1024 * 1024,
      env: sanitizedGitEnv(),
    });
    return stdout.trim();
  } catch (error: unknown) {
    const detail =
      error && typeof error === 'object' && 'stderr' in error && typeof error.stderr === 'string' && error.stderr.trim()
        ? error.stderr.trim()
        : error instanceof Error
          ? error.message
          : String(error);
    throw new Error(`git ${args.join(' ')} failed: ${detail}`);
  }
}

async function readHeadCommit(dir: string): Promise<string | undefined> {
  if (!existsSync(path.join(dir, '.git'))) return undefined;
  try {
    const sha = await runGit(dir, ['rev-parse', 'HEAD']);
    return COMMIT_HEX_RE.test(sha) ? sha.toLowerCase() : undefined;
  } catch {
    return undefined;
  }
}

function isRemotePartialCloneCapable(repoUrl: string): boolean {
  return /^https?:\/\//i.test(repoUrl) || /^ssh:\/\//i.test(repoUrl) || repoUrl.startsWith('git@');
}

export interface SyncGalleryOptions {
  readonly targetDir: string;
  readonly repoUrl?: string;
  readonly commit?: string;
  readonly includeEmbeddings?: boolean;
  readonly partialClone?: boolean;
}

export interface SyncGalleryResult {
  readonly galleryDir: string;
  readonly repoUrl: string;
  readonly commit: string;
  readonly reused: boolean;
  readonly filesPresent: readonly string[];
}

/**
 * Sync only the lightweight gallery retrieval index (~8 MB without embeddings, ~22 MB with embeddings)
 * at an exact pinned Git commit SHA via sparse-checkout. Never pulls all 3,449 full images upfront.
 */
export async function syncGalleryIndex(options: SyncGalleryOptions): Promise<SyncGalleryResult> {
  const targetDir = path.resolve(options.targetDir);
  const repoUrl = assertSafeGalleryRepoUrl(options.repoUrl ?? DEFAULT_GALLERY_SOURCE.repoUrl);
  const commit = assertValidCommit(options.commit ?? DEFAULT_GALLERY_SOURCE.commit);
  const includeEmbeddings = options.includeEmbeddings ?? false;
  const sparsePaths = [
    ...INDEX_REQUIRED_FILES,
    ...INDEX_OPTIONAL_FILES,
    ...(includeEmbeddings ? EMBEDDING_FILES : []),
  ];

  mkdirSync(targetDir, {recursive: true});

  const existingHead = await readHeadCommit(targetDir);
  const requiredOnDisk = INDEX_REQUIRED_FILES.every(rel => existsSync(path.join(targetDir, rel)));
  const embeddingsReady = !includeEmbeddings || EMBEDDING_FILES.every(rel => existsSync(path.join(targetDir, rel)));

  if (existingHead === commit && requiredOnDisk && embeddingsReady) {
    const filesPresent = sparsePaths.filter(rel => existsSync(path.join(targetDir, rel)));
    return deepFreeze({galleryDir: targetDir, repoUrl, commit, reused: true, filesPresent});
  }

  if (!existsSync(path.join(targetDir, '.git'))) {
    await runGit(targetDir, ['init', '-q']);
    await runGit(targetDir, ['remote', 'add', '--', 'origin', repoUrl]);
  } else {
    const remotes = (await runGit(targetDir, ['remote'])).split(/\r?\n/).filter(Boolean);
    if (remotes.includes('origin')) {
      await runGit(targetDir, ['remote', 'set-url', '--', 'origin', repoUrl]);
    } else {
      await runGit(targetDir, ['remote', 'add', '--', 'origin', repoUrl]);
    }
  }

  await runGit(targetDir, ['sparse-checkout', 'init', '--no-cone']);
  await runGit(targetDir, ['sparse-checkout', 'set', '--no-cone', '--', ...sparsePaths]);

  const usePartialClone = options.partialClone ?? isRemotePartialCloneCapable(repoUrl);
  const fetchArgs = [
    'fetch',
    '--depth',
    '1',
    ...(usePartialClone ? ['--filter=blob:none'] : []),
    'origin',
    commit,
  ];
  await runGit(targetDir, fetchArgs);
  await runGit(targetDir, ['checkout', '--detach', 'FETCH_HEAD']);

  const checkedOut = await readHeadCommit(targetDir);
  if (checkedOut !== commit) {
    throw new Error(`Pinned gallery commit mismatch: expected ${commit}, checked out ${checkedOut ?? 'none'}`);
  }

  for (const rel of INDEX_REQUIRED_FILES) {
    if (!existsSync(path.join(targetDir, rel))) {
      throw new Error(`Required gallery index file missing after sparse sync: ${rel}`);
    }
  }
  if (includeEmbeddings) {
    for (const rel of EMBEDDING_FILES) {
      if (!existsSync(path.join(targetDir, rel))) {
        throw new Error(`Requested gallery embedding file missing after sparse sync: ${rel}`);
      }
    }
  }

  const filesPresent = sparsePaths.filter(rel => existsSync(path.join(targetDir, rel)));
  return deepFreeze({galleryDir: targetDir, repoUrl, commit, reused: false, filesPresent});
}

export interface LoadGalleryOptions {
  readonly loadEmbeddings?: boolean;
  readonly expectedCommit?: string;
  readonly repoUrl?: string;
}

function readFloat32File(filePath: string): Float32Array {
  const buf = readFileSync(filePath);
  if (buf.byteLength % 4 !== 0) {
    throw new Error(`Invalid Float32 embedding binary length (${buf.byteLength}): ${filePath}`);
  }
  const copy = new Uint8Array(buf.byteLength);
  copy.set(buf);
  return new Float32Array(copy.buffer);
}

/**
 * Load and validate a GalleryIndex from any local checkout directory
 * (e.g. .cache/figure-gallery, a custom clone, or a local test fixture).
 */
export async function loadGalleryFromDir(
  galleryDir: string,
  options: LoadGalleryOptions = {},
): Promise<GalleryIndex> {
  const resolved = path.resolve(galleryDir);
  for (const rel of INDEX_REQUIRED_FILES) {
    const filePath = path.join(resolved, rel);
    if (!existsSync(filePath)) {
      throw new Error(`Missing required gallery file: ${filePath}`);
    }
  }

  const headCommit = await readHeadCommit(resolved);
  if (options.expectedCommit) {
    const expected = assertValidCommit(options.expectedCommit);
    if (headCommit !== expected) {
      throw new Error(
        `Gallery commit mismatch in ${resolved}: expected ${expected}, found ${headCommit ?? 'non-git directory'}`,
      );
    }
  }

  const figuresPath = assertContainedRegularFile(resolved, 'forge/data/figures.json');
  const idsPath = assertContainedRegularFile(resolved, 'forge/data/ids.json');
  const bm25Path = assertContainedRegularFile(resolved, 'forge/data/bm25.json');
  const figures = JSON.parse(readFileSync(figuresPath, 'utf8')) as unknown;
  const ids = JSON.parse(readFileSync(idsPath, 'utf8')) as unknown;
  const bm25 = JSON.parse(readFileSync(bm25Path, 'utf8')) as unknown;

  let imageEmbeddings: Float32Array | undefined;
  let textEmbeddings: Float32Array | undefined;
  if (options.loadEmbeddings) {
    const imgRaw = path.join(resolved, 'forge/data/image_emb.bin');
    const txtRaw = path.join(resolved, 'forge/data/text_emb.bin');
    if (!existsSync(imgRaw) || !existsSync(txtRaw)) {
      throw new Error(`Embedding binaries missing in ${resolved}; run syncGalleryIndex({includeEmbeddings: true})`);
    }
    imageEmbeddings = readFloat32File(assertContainedRegularFile(resolved, 'forge/data/image_emb.bin'));
    textEmbeddings = readFloat32File(assertContainedRegularFile(resolved, 'forge/data/text_emb.bin'));
  }

  return buildGalleryIndex({
    figures,
    ids,
    bm25,
    ...(imageEmbeddings ? {imageEmbeddings} : {}),
    ...(textEmbeddings ? {textEmbeddings} : {}),
    provenance: {
      ...(options.repoUrl ? {repoUrl: options.repoUrl} : {}),
      ...(headCommit ? {commit: headCommit} : {}),
      galleryRoot: resolved,
    },
  });
}

function guessImageMime(relativePath: string): string {
  const ext = path.posix.extname(relativePath).toLowerCase();
  if (ext === '.png') return 'image/png';
  if (ext === '.webp') return 'image/webp';
  return 'image/jpeg';
}

export interface MaterializedReference {
  readonly id: string;
  readonly rank: number;
  readonly imagePath: string;
  readonly absolutePath: string;
  readonly mimeType: string;
  readonly byteLength: number;
  readonly sha256: string;
  readonly attribution: ReferenceAttribution;
}

/**
 * Lazily materialize only the selected reference images from a ReferencePack
 * inside a sparse Git gallery checkout, verifying paths and returning SHA-256 hashes.
 */
export async function materializeReferenceImages(
  galleryDir: string,
  pack: ReferencePack,
): Promise<readonly MaterializedReference[]> {
  const resolved = path.resolve(galleryDir);
  if (pack.provenance.commit) {
    const head = await readHeadCommit(resolved);
    if (head && head !== pack.provenance.commit) {
      throw new Error(
        `ReferencePack commit (${pack.provenance.commit}) does not match gallery HEAD (${head})`,
      );
    }
  }

  const missing: string[] = [];
  for (const item of pack.items) {
    relativeSource(item.figure.image);
    if (item.figure.image.startsWith('-')) {
      throw new Error(`Unsafe gallery image path starting with '-': ${item.figure.image}`);
    }
    const full = path.resolve(resolved, item.figure.image);
    if (!full.startsWith(resolved + path.sep)) {
      throw new Error(`Gallery image escapes root: ${item.figure.image}`);
    }
    if (!existsSync(full)) missing.push(item.figure.image);
  }

  if (missing.length > 0) {
    if (!existsSync(path.join(resolved, '.git'))) {
      throw new Error(`Missing gallery reference image(s) in non-git directory: ${missing.join(', ')}`);
    }
    await runGit(resolved, ['sparse-checkout', 'add', '--', ...missing]);
  }

  const results: MaterializedReference[] = pack.items.map(item => {
    const rawPath = path.resolve(resolved, item.figure.image);
    if (!existsSync(rawPath)) {
      throw new Error(`Failed to materialize reference image: ${item.figure.image}`);
    }
    const absolutePath = assertContainedRegularFile(resolved, item.figure.image);
    const bytes = readFileSync(absolutePath);
    if (bytes.byteLength === 0) {
      throw new Error(`Materialized reference image is empty: ${item.figure.image}`);
    }
    return {
      id: item.figure.id,
      rank: item.rank,
      imagePath: item.figure.image,
      absolutePath,
      mimeType: guessImageMime(item.figure.image),
      byteLength: bytes.byteLength,
      sha256: digest(bytes),
      attribution: item.attribution,
    };
  });

  return deepFreeze(results);
}
