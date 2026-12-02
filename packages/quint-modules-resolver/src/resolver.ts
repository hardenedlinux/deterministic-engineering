// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {readFileSync} from 'node:fs';
import {fileSourceResolver} from '@informalsystems/quint';
import {isBareSpecifier, resolveQuintSpec} from './spec.ts';
import {expandExtendedQntFile, hasExtendDirectives} from './compose.ts';

export {isBareSpecifier} from './spec.ts';

export type SourceResolver = ReturnType<typeof fileSourceResolver>;
export type SourceLookupPath = ReturnType<SourceResolver['lookupPath']>;

/**
 * Package-aware Quint SourceResolver with transparent single-parent `@quint-extends`
 * and `@quint-const` expansion:
 * - Relative and absolute imports delegate path lookup to Quint's native fileSourceResolver.
 * - Bare package specifiers resolve via hardened `resolveQuintSpec` (package-root containment,
 *   .qnt-only enforcement, and symlink-escape refusal).
 * - Loaded `.qnt` files declaring `@quint-extends` / `@quint-const` expand in memory via `composeQuintAst`.
 */
export function packageSourceResolver(
  sourceCode: Map<string, string> = new Map(),
  replacer: (path: string) => string = path => path,
): SourceResolver {
  const nativeResolver = fileSourceResolver(sourceCode, replacer);
  return {
    lookupPath(basepath: string, importPath: string): SourceLookupPath {
      if (!isBareSpecifier(importPath)) {
        return nativeResolver.lookupPath(basepath, importPath);
      }
      const resolved = resolveQuintSpec(importPath, basepath);
      return {
        normalizedPath: resolved.fullPath,
        toSourceName: () => replacer(importPath),
      };
    },
    load(lookupPath: SourceLookupPath) {
      let raw: string | undefined;
      try {
        raw = readFileSync(lookupPath.normalizedPath, 'utf8');
      } catch {
        return nativeResolver.load(lookupPath);
      }
      if (hasExtendDirectives(raw)) {
        const expanded = expandExtendedQntFile(lookupPath.normalizedPath).expandedText;
        const loaded = nativeResolver.load(lookupPath);
        if (loaded.isRight()) {
          sourceCode.set(lookupPath.normalizedPath, expanded);
          return loaded.map(() => expanded);
        }
        return loaded;
      }
      return nativeResolver.load(lookupPath);
    },
    stempath(lookupPath: SourceLookupPath): string {
      return nativeResolver.stempath(lookupPath);
    },
  };
}
