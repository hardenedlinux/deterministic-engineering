// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

import {randomBytes} from 'node:crypto';
import {lstatSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync} from 'node:fs';
import path from 'node:path';
import type {ReferencePack} from '../gallery/types';
import {defineStyleGrammar} from './pipeline';
import type {StyleGrammar} from './types';

const SAFE_KEY_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

function assertNotSymlinkIfExists(targetPath: string, label: string): boolean {
  try {
    const st = lstatSync(targetPath);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing symlinked ${label}: ${targetPath}`);
    }
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return false;
    throw err;
  }
}

function resolveCachePath(cacheDir: string, key: string): string {
  if (!SAFE_KEY_RE.test(key) || key.includes('..')) {
    throw new Error(`Invalid StyleGrammar cache key: ${key}`);
  }
  const root = path.resolve(cacheDir);
  assertNotSymlinkIfExists(root, 'StyleGrammar cache directory');
  const full = path.resolve(root, `${key}.grammar.json`);
  if (!full.startsWith(root + path.sep)) {
    throw new Error(`StyleGrammar cache key escapes directory: ${key}`);
  }
  return full;
}

/** Persist a validated StyleGrammar atomically under a local cache directory (BUG-R39: symlink-safe + atomic rename). */
export function saveStyleGrammar(cacheDir: string, key: string, grammar: StyleGrammar): string {
  const {grammarSHA256, ...raw} = grammar;
  const verified = defineStyleGrammar(raw);
  if (verified.grammarSHA256 !== grammarSHA256) {
    throw new Error('Cannot save StyleGrammar with mismatched grammarSHA256');
  }
  const filePath = resolveCachePath(cacheDir, key);
  const exists = assertNotSymlinkIfExists(filePath, 'StyleGrammar cache file');
  if (exists && !lstatSync(filePath).isFile()) {
    throw new Error(`Refusing non-regular StyleGrammar cache target: ${filePath}`);
  }
  mkdirSync(path.dirname(filePath), {recursive: true});
  const tmpPath = `${filePath}.tmp-${randomBytes(8).toString('hex')}`;
  try {
    writeFileSync(tmpPath, JSON.stringify(verified, null, 2) + '\n', 'utf8');
    renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      unlinkSync(tmpPath);
    } catch {
      // best-effort temp cleanup
    }
    throw err;
  }
  return filePath;
}

/** Load and re-verify a cached StyleGrammar, refusing symlinks and corrupted or tampered entries. */
export function loadStyleGrammar(cacheDir: string, key: string, pack?: ReferencePack): StyleGrammar | undefined {
  const filePath = resolveCachePath(cacheDir, key);
  if (!assertNotSymlinkIfExists(filePath, 'StyleGrammar cache file')) return undefined;
  if (!lstatSync(filePath).isFile()) {
    throw new Error(`Refusing non-regular StyleGrammar cache file: ${filePath}`);
  }
  const parsed = JSON.parse(readFileSync(filePath, 'utf8')) as unknown;
  if (!parsed || typeof parsed !== 'object' || !('grammarSHA256' in parsed)) {
    throw new Error(`Malformed cached StyleGrammar: ${filePath}`);
  }
  const {grammarSHA256, ...raw} = parsed as Record<string, unknown>;
  const verified = defineStyleGrammar(raw, pack);
  if (verified.grammarSHA256 !== grammarSHA256) {
    throw new Error(`Tampered cached StyleGrammar hash mismatch: ${filePath}`);
  }
  return verified;
}
