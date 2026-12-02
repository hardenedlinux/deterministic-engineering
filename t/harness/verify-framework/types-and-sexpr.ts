// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {existsSync, lstatSync, readdirSync, readFileSync} from 'node:fs';
import {join, relative, resolve} from 'node:path';

export const REPO_ROOT = resolve(import.meta.dir, '../../..');
export const BUILD_DIR = join(REPO_ROOT, '.data/test-runs/verify-framework');
export const AUTO_EXPORTED_ENV_PREFIXES = ['RESOURCE_CARGO', 'RESOURCE_RUSTC', 'SOURCE_CONTRACT_'];
export const SKIP_WALK_DIRS = new Set([
  'node_modules',
  'target',
  '.lake',
  '.devenv',
  'vendor',
  '.git',
  '.gerbil',
  '.data',
]);

export type UnitKind = 'scheme' | 'ts' | 'c' | 'cbmc' | 'cpp' | 'rust' | 'go' | 'lean' | 'pkg' | 'quint';

export interface VerificationUnit {
  id: string;
  kind: UnitKind;
  mount: string;
  module: string;
  domain: string;
  tags: string[];
  inputs: string[];
  conflictKey: string | null;
  timeoutSec: number;
  meta: Record<string, unknown>;
}

export interface QueryOptions {
  tagGroups: string[][];
  allTags: string[];
  mounts: Set<string>;
  langs: Set<string>;
  domains: Set<string>;
  modules: Set<string>;
  only: Set<string>;
  skip: Set<string>;
  portable: boolean;
  includeExternal: boolean;
  impact: boolean;
  changedFiles: string[];
  cacheDir: string | null;
  jobs: number;
  planOnly: boolean;
  reportPath: string | null;
  limit: number | null;
  checkAxioms: boolean;
}

export interface UnitOutcome {
  id: string;
  kind: UnitKind;
  status: 'pass' | 'cached' | 'fail';
  digest: string;
  durationMs: number;
  detail: string;
}

export interface CacheEntry {
  digest: string;
  passedAt: string;
  detail: string;
}

export interface CacheFile {
  schema: string;
  entries: Record<string, CacheEntry>;
}

export function listDirSorted(dir: string): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).sort();
}

export function findFiles(dir: string, predicate: (fullPath: string, name: string) => boolean): string[] {
  if (!existsSync(dir)) return [];
  const results: string[] = [];
  const walk = (current: string) => {
    for (const name of listDirSorted(current)) {
      if (SKIP_WALK_DIRS.has(name)) continue;
      const full = join(current, name);
      let st;
      try {
        st = lstatSync(full);
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') continue;
        throw err;
      }
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        walk(full);
      } else if (st.isFile() && predicate(full, name)) {
        results.push(full);
      }
    }
  };
  walk(dir);
  return results;
}

export function collectInputFiles(paths: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  const addFile = (full: string) => {
    const rel = relative(REPO_ROOT, full);
    if (!seen.has(rel)) {
      seen.add(rel);
      out.push(rel);
    }
  };
  for (const p of paths) {
    const full = resolve(REPO_ROOT, p);
    let st;
    try {
      st = lstatSync(full);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') continue;
      throw err;
    }
    if (st.isSymbolicLink()) continue;
    if (st.isDirectory()) {
      for (const f of findFiles(full, () => true)) addFile(f);
    } else if (st.isFile()) {
      addFile(full);
    }
  }
  return out.sort();
}

export type SExpr = string | SExpr[];

export function tokenizeSexpr(src: string): string[] {
  const tokens: string[] = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i]!;
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
      i++;
      continue;
    }
    if (ch === ';') {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }
    if (ch === '(' || ch === ')' || ch === "'") {
      tokens.push(ch);
      i++;
      continue;
    }
    if (ch === '"') {
      let s = '"';
      i++;
      while (i < n && src[i] !== '"') {
        if (src[i] === '\\' && i + 1 < n) {
          s += src[i]! + src[i + 1]!;
          i += 2;
        } else {
          s += src[i]!;
          i++;
        }
      }
      if (i < n) {
        s += '"';
        i++;
      }
      tokens.push(s);
      continue;
    }
    let atom = '';
    while (i < n && !' \t\n\r()"\';'.includes(src[i]!)) {
      atom += src[i]!;
      i++;
    }
    if (atom.length > 0) tokens.push(atom);
  }
  return tokens;
}

export function parseSexprs(src: string): SExpr[] {
  const tokens = tokenizeSexpr(src);
  let pos = 0;
  const parseOne = (): SExpr => {
    const tok = tokens[pos++];
    if (tok === undefined) return '';
    if (tok === "'") {
      return ['quote', parseOne()];
    }
    if (tok === '(') {
      const list: SExpr[] = [];
      while (pos < tokens.length && tokens[pos] !== ')') {
        list.push(parseOne());
      }
      if (tokens[pos] === ')') pos++;
      return list;
    }
    return tok;
  };
  const forms: SExpr[] = [];
  while (pos < tokens.length) {
    if (tokens[pos] === ')') {
      pos++;
      continue;
    }
    forms.push(parseOne());
  }
  return forms;
}

export function unquoteString(atom: SExpr | undefined): string | null {
  if (typeof atom !== 'string') return null;
  if (atom.startsWith('"') && atom.endsWith('"') && atom.length >= 2) {
    return atom.slice(1, -1);
  }
  return null;
}

export function extractSymbolList(expr: SExpr | undefined): string[] {
  if (!Array.isArray(expr)) return [];
  const inner = expr[0] === 'quote' && Array.isArray(expr[1]) ? expr[1] : expr;
  return inner.filter((x): x is string => typeof x === 'string' && !x.startsWith('"'));
}

export function extractInterfaceMeta(ifacePath: string): {identity: string | null; tags: string[]} {
  const forms = parseSexprs(readFileSync(ifacePath, 'utf8'));
  let identity: string | null = null;
  const tags: string[] = [];
  const walk = (node: SExpr) => {
    if (!Array.isArray(node)) return;
    for (let i = 0; i < node.length; i++) {
      const cur = node[i];
      if (cur === 'identity:' && i + 1 < node.length) {
        const next = node[i + 1];
        if (Array.isArray(next) && next[0] === 'quote' && typeof next[1] === 'string') {
          identity = next[1];
        } else if (typeof next === 'string') {
          identity = next.replace(/^'/, '');
        }
      } else if (cur === 'tags:' && i + 1 < node.length) {
        for (const t of extractSymbolList(node[i + 1])) {
          if (!tags.includes(t)) tags.push(t);
        }
      } else if (Array.isArray(cur)) {
        walk(cur);
      }
    }
  };
  for (const f of forms) walk(f);
  return {identity, tags};
}

export function extractLibraryImportDeps(modDir: string): string[] {
  const deps = new Set<string>();
  const ssFiles = listDirSorted(modDir).filter((f) => f.endsWith('.ss'));
  for (const fname of ssFiles) {
    const src = readFileSync(join(modDir, fname), 'utf8');
    for (const m of src.matchAll(/:deterministic-engineering\/library\/([A-Za-z0-9_-]+)/g)) {
      deps.add(m[1]!);
    }
    for (const m of src.matchAll(/"\.\.\/([A-Za-z0-9_-]+)\//g)) {
      deps.add(m[1]!);
    }
  }
  return [...deps].sort();
}

export function computeTransitiveLibraryDeps(directMap: Map<string, string[]>, rootMod: string): string[] {
  const visited = new Set<string>([rootMod]);
  const queue = [rootMod];
  while (queue.length > 0) {
    const cur = queue.shift()!;
    for (const dep of directMap.get(cur) ?? []) {
      if (!visited.has(dep) && directMap.has(dep)) {
        visited.add(dep);
        queue.push(dep);
      }
    }
  }
  return [...visited].sort();
}

export function detectMandatoryEnvTags(filePath: string): string[] {
  const src = readFileSync(filePath, 'utf8');
  const tags: string[] = [];
  for (const m of src.matchAll(/\(getenv\s+"([A-Z0-9_]+)"\s*\)/g)) {
    const envVar = m[1]!;
    const autoPopulated = AUTO_EXPORTED_ENV_PREFIXES.some((p) => envVar.startsWith(p));
    if (!autoPopulated) {
      if (!tags.includes('requires:env')) tags.push('requires:env');
    }
  }
  return tags;
}
