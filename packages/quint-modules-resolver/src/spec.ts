// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {existsSync, lstatSync, readdirSync, readFileSync, realpathSync} from 'node:fs';
import {createRequire} from 'node:module';
import {dirname, isAbsolute, relative, resolve} from 'node:path';

export interface ResolvedQuintFile {
  fullPath: string;
  packageName?: string;
  packageRoot?: string;
}

export function isBareSpecifier(specifier: string): boolean {
  return specifier.length > 0 && !specifier.startsWith('.') && !isAbsolute(specifier);
}

export function findEnclosingPackage(filePath: string): {name: string; root: string} | undefined {
  let cur = dirname(filePath);
  while (true) {
    const pkgPath = resolve(cur, 'package.json');
    if (existsSync(pkgPath)) {
      try {
        const parsed = JSON.parse(readFileSync(pkgPath, 'utf8')) as {name?: string};
        if (parsed.name) {
          return {name: parsed.name, root: cur};
        }
      } catch (err) {
        throw new Error(`Invalid package.json at '${pkgPath}': ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    const parent = dirname(cur);
    if (parent === cur) return undefined;
    cur = parent;
  }
}

export function hasNodeModulesInAncestors(startDir: string): boolean {
  let cur = startDir;
  while (true) {
    if (existsSync(resolve(cur, 'node_modules'))) return true;
    const parent = dirname(cur);
    if (parent === cur) return false;
    cur = parent;
  }
}

export function resolveQuintSpec(spec: string, fromDir: string = process.cwd()): ResolvedQuintFile {
  const candidates = spec.endsWith('.qnt') ? [spec] : [spec, `${spec}.qnt`];
  if (!isBareSpecifier(spec)) {
    for (const c of candidates) {
      const full = isAbsolute(c) ? c : resolve(fromDir, c);
      if (existsSync(full)) {
        const pkg = findEnclosingPackage(full);
        return {fullPath: full, packageName: pkg?.name, packageRoot: pkg?.root};
      }
    }
    throw new Error(`Could not resolve Quint module '${spec}' from '${fromDir}'`);
  }

  const anchors: string[] = [];
  if (process.env.QUINT_RESOLVE_ROOT) {
    const resolveRoot = resolve(process.env.QUINT_RESOLVE_ROOT);
    // Support resolving workspace packages directly under <QUINT_RESOLVE_ROOT>/packages/*
    // so downstream overlays can verify against unpublished local upstream models.
    const packagesDir = resolve(resolveRoot, 'packages');
    if (existsSync(packagesDir)) {
      for (const entry of readdirSync(packagesDir, {withFileTypes: true})) {
        if (!entry.isDirectory()) continue;
        const pkgRoot = resolve(packagesDir, entry.name);
        const pkgJson = resolve(pkgRoot, 'package.json');
        if (!existsSync(pkgJson)) continue;
        try {
          const parsed = JSON.parse(readFileSync(pkgJson, 'utf8')) as {name?: string};
          if (parsed.name && spec.startsWith(`${parsed.name}/`)) {
            const sub = spec.slice(parsed.name.length + 1);
            if (!sub || sub.includes('\0') || sub.includes('\\') || isAbsolute(sub)) {
              throw new Error(`Invalid Quint bare specifier subpath: ${JSON.stringify(spec)}`);
            }
            const realPkgRoot = realpathSync(pkgRoot);
            for (const c of sub.endsWith('.qnt') ? [sub] : [sub, `${sub}.qnt`]) {
              const full = resolve(realPkgRoot, c);
              const rel = relative(realPkgRoot, full);
              if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) {
                throw new Error(`Bare Quint specifier escapes package root '${parsed.name}': ${JSON.stringify(spec)}`);
              }
              if (existsSync(full)) {
                if (lstatSync(full).isSymbolicLink()) {
                  throw new Error(`Bare Quint specifier target must not be a symlink: ${JSON.stringify(spec)}`);
                }
                const realFull = realpathSync(full);
                const realRel = relative(realPkgRoot, realFull);
                if (realRel === '' || realRel.startsWith('..') || isAbsolute(realRel)) {
                  throw new Error(`Bare Quint specifier realpath escapes package root '${parsed.name}': ${JSON.stringify(spec)}`);
                }
                return {fullPath: realFull, packageName: parsed.name, packageRoot: realPkgRoot};
              }
            }
          }
        } catch (err) {
          throw new Error(`Invalid workspace package.json at '${pkgJson}': ${err instanceof Error ? err.message : String(err)}`);
        }
      }
    }
    anchors.push(resolve(resolveRoot, '_quint_resolver_.qnt'));
  }
  if (hasNodeModulesInAncestors(fromDir)) {
    anchors.push(resolve(fromDir, '_quint_resolver_.qnt'));
  }
  if (hasNodeModulesInAncestors(process.cwd())) {
    anchors.push(resolve(process.cwd(), '_quint_resolver_.qnt'));
  }
  if (process.argv[1] && hasNodeModulesInAncestors(dirname(resolve(process.argv[1])))) {
    anchors.push(resolve(process.argv[1]));
  }
  anchors.push(import.meta.url);

  if (spec.includes('\0') || spec.includes('\\') || spec.startsWith('node:') || spec.split('/').includes('..')) {
    throw new Error(`Invalid or unsafe bare Quint specifier: ${JSON.stringify(spec)}`);
  }

  let lastErr: unknown;
  for (const anchor of anchors) {
    const req = createRequire(anchor);
    for (const c of candidates) {
      let full: string;
      try {
        full = req.resolve(c);
      } catch (err) {
        lastErr = err;
        continue;
      }
      if (!full.endsWith('.qnt')) {
        throw new Error(`Bare Quint specifier resolved to non-.qnt file: ${JSON.stringify(spec)} -> ${full}`);
      }
      const pkg = findEnclosingPackage(full);
      if (!pkg) {
        throw new Error(`Bare Quint specifier resolved outside any package: ${JSON.stringify(spec)}`);
      }
      const realPkgRoot = realpathSync(pkg.root);
      const realFull = realpathSync(full);
      const realRel = relative(realPkgRoot, realFull);
      if (realRel === '' || realRel.startsWith('..') || isAbsolute(realRel)) {
        throw new Error(`Bare Quint specifier realpath escapes package root '${pkg.name}': ${JSON.stringify(spec)}`);
      }
      return {fullPath: realFull, packageName: pkg.name, packageRoot: realPkgRoot};
    }
  }
  throw lastErr ?? new Error(`Could not resolve bare Quint specifier '${spec}'`);
}
