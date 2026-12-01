// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

import {existsSync, mkdirSync, readFileSync, writeFileSync} from 'node:fs';
import path from 'node:path';
import type {ReferencePack} from '../gallery/types';
import {defineStyleGrammar} from './pipeline';
import type {StyleGrammar} from './types';

const SAFE_KEY_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

function resolveCachePath(cacheDir: string, key: string): string {
  if (!SAFE_KEY_RE.test(key) || key.includes('..')) {
    throw new Error(`Invalid StyleGrammar cache key: ${key}`);
  }
  const root = path.resolve(cacheDir);
  const full = path.resolve(root, `${key}.grammar.json`);
  if (!full.startsWith(root + path.sep)) {
    throw new Error(`StyleGrammar cache key escapes directory: ${key}`);
  }
  return full;
}

/** Persist a validated StyleGrammar under a local cache directory (e.g. .cache/render/style-grammars). */
export function saveStyleGrammar(cacheDir: string, key: string, grammar: StyleGrammar): string {
  const {grammarSHA256, ...raw} = grammar;
  const verified = defineStyleGrammar(raw);
  if (verified.grammarSHA256 !== grammarSHA256) {
    throw new Error('Cannot save StyleGrammar with mismatched grammarSHA256');
  }
  const filePath = resolveCachePath(cacheDir, key);
  mkdirSync(path.dirname(filePath), {recursive: true});
  writeFileSync(filePath, JSON.stringify(verified, null, 2) + '\n', 'utf8');
  return filePath;
}

/** Load and re-verify a cached StyleGrammar, refusing corrupted or tampered entries. */
export function loadStyleGrammar(cacheDir: string, key: string, pack?: ReferencePack): StyleGrammar | undefined {
  const filePath = resolveCachePath(cacheDir, key);
  if (!existsSync(filePath)) return undefined;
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
