// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {existsSync, readFileSync, statSync} from 'node:fs';
import {basename, dirname, join, relative} from 'node:path';
import {
  REPO_ROOT,
  collectInputFiles,
  computeTransitiveLibraryDeps,
  detectMandatoryEnvTags,
  extractInterfaceMeta,
  extractLibraryImportDeps,
  extractSymbolList,
  findFiles,
  listDirSorted,
  parseSexprs,
  unquoteString,
  type SExpr,
  type UnitKind,
  type VerificationUnit,
} from './types-and-sexpr.ts';

export interface YuanxuMountDecl {
  relDir: string;
  mount: string;
  testDir: string;
  profiles: string[];
}

export function parseInitMounts(): YuanxuMountDecl[] {
  const initPath = join(REPO_ROOT, 'init.ss');
  if (!existsSync(initPath)) return [];
  const forms = parseSexprs(readFileSync(initPath, 'utf8'));
  const yuanxuForm = forms.find((f) => Array.isArray(f) && f[0] === 'yuanxu!') as SExpr[] | undefined;
  if (!yuanxuForm) return [];

  const mounts: YuanxuMountDecl[] = [];
  let i = 1;
  while (i < yuanxuForm.length) {
    if (yuanxuForm[i] === ':load-modules') {
      const target = yuanxuForm[i + 1];
      const relDir = unquoteString(target);
      i += 2;
      let mount = '';
      let testDir = './t';
      let profiles: string[] = [];
      while (i < yuanxuForm.length && yuanxuForm[i] !== ':load-modules') {
        const tok = yuanxuForm[i];
        if (tok === 'mount:' && typeof yuanxuForm[i + 1] === 'string') {
          mount = yuanxuForm[i + 1] as string;
          i += 2;
        } else if (tok === ':test-dir') {
          testDir = unquoteString(yuanxuForm[i + 1]) ?? testDir;
          i += 2;
        } else if (tok === ':profiles' && Array.isArray(yuanxuForm[i + 1])) {
          profiles = extractSymbolList(yuanxuForm[i + 1]);
          i += 2;
        } else {
          i++;
        }
      }
      if (relDir && mount) {
        mounts.push({
          relDir: relDir.replace(/^\.\//, ''),
          mount,
          testDir: testDir.replace(/^\.\//, ''),
          profiles,
        });
      }
    } else {
      i++;
    }
  }
  return mounts;
}

function deriveMountDomain(mount: string, tags: string[]): string {
  const parts = mount.split('.');
  if (parts.length >= 3) return parts[parts.length - 1]!.toLowerCase();
  if (tags.includes('defense') || tags.includes('de.layer.defense')) return 'defense';
  if (tags.includes('funflow') || tags.includes('verification')) return 'multi-method';
  return mount.toLowerCase();
}

export function discoverYuanxuUnits(): VerificationUnit[] {
  const units: VerificationUnit[] = [];
  const mounts = parseInitMounts();

  const libDir = join(REPO_ROOT, 'library');
  const libDirectDeps = new Map<string, string[]>();
  if (existsSync(libDir)) {
    for (const mod of listDirSorted(libDir)) {
      const modDir = join(libDir, mod);
      if (statSync(modDir).isDirectory()) {
        libDirectDeps.set(mod, extractLibraryImportDeps(modDir));
      }
    }
  }

  for (const m of mounts) {
    const rootDir = join(REPO_ROOT, m.relDir);
    if (!existsSync(rootDir)) continue;
    for (const mod of listDirSorted(rootDir)) {
      const modDir = join(rootDir, mod);
      if (!statSync(modDir).isDirectory()) continue;
      const ifacePath = join(modDir, 'interface.ss');
      if (!existsSync(ifacePath)) continue;

      const {identity, tags: ifaceTags} = extractInterfaceMeta(ifacePath);
      const modId = identity ?? mod;
      const domain = deriveMountDomain(m.mount, ifaceTags);
      const ownedTestDir = join(REPO_ROOT, m.testDir, 'yanxu', m.mount, mod);
      const testFiles = findFiles(ownedTestDir, (_, name) => name.endsWith('-test.ss'));

      const depDirs =
        m.mount === 'Library'
          ? computeTransitiveLibraryDeps(libDirectDeps, mod).map((d) => join('library', d))
          : [join(m.relDir, mod)];

      for (const tf of testFiles) {
        const relTf = relative(REPO_ROOT, tf);
        const stem = basename(tf, '.ss');
        const envTags = detectMandatoryEnvTags(tf);
        const tagSet = new Set<string>([
          ...ifaceTags,
          ...m.profiles,
          ...envTags,
          'scheme',
          'lang:scheme',
          `mount:${m.mount}`,
          `module:${modId}`,
          `domain:${domain}`,
          domain,
          `scheme:${domain}`,
        ]);
        if (ifaceTags.includes('de.layer.defense') || ifaceTags.includes('quint.engineering.defense')) {
          tagSet.add('defense');
        }
        const timeoutSec = ifaceTags.includes('funflow') || stem.includes('fleet') ? 600 : 120;
        const inputs = collectInputFiles(['init.ss', ...depDirs, relTf]);
        units.push({
          id: `scheme:${m.mount}/${mod}/${stem}`,
          kind: 'scheme',
          mount: m.mount,
          module: modId,
          domain,
          tags: [...tagSet].sort(),
          inputs,
          conflictKey: null,
          timeoutSec,
          meta: {testPath: relTf, sourceDir: join(m.relDir, mod)},
        });
      }
    }
  }

  const integrationRoot = join(REPO_ROOT, 't/integration');
  for (const group of listDirSorted(integrationRoot)) {
    const groupDir = join(integrationRoot, group);
    if (!statSync(groupDir).isDirectory()) continue;
    for (const tf of findFiles(groupDir, (_, name) => name.endsWith('-test.ss'))) {
      const relTf = relative(REPO_ROOT, tf);
      const stem = basename(tf, '.ss');
      const envTags = detectMandatoryEnvTags(tf);
      const tagSet = new Set<string>([
        'scheme',
        'lang:scheme',
        'integration',
        `integration.${group}`,
        'mount:Integration',
        `module:${group}`,
        `domain:${group}`,
        group,
        ...envTags,
      ]);
      units.push({
        id: `scheme:Integration/${group}/${stem}`,
        kind: 'scheme',
        mount: 'Integration',
        module: group,
        domain: group,
        tags: [...tagSet].sort(),
        inputs: collectInputFiles(['init.ss', relTf]),
        conflictKey: null,
        timeoutSec: 180,
        meta: {testPath: relTf},
      });
    }
  }

  return units;
}

export function discoverPolyglotUnits(): VerificationUnit[] {
  const units: VerificationUnit[] = [];
  const langRoot = join(REPO_ROOT, 'languages-engineering');
  if (!existsSync(langRoot)) return units;

  for (const lang of listDirSorted(langRoot)) {
    const langDir = join(langRoot, lang);
    if (!statSync(langDir).isDirectory()) continue;

    for (const domain of listDirSorted(langDir)) {
      const domainDir = join(langDir, domain);
      if (!statSync(domainDir).isDirectory()) continue;

      if (lang === 'ts') {
        const subjectDirs = listDirSorted(domainDir)
          .map((e) => join(domainDir, e))
          .filter((p) => statSync(p).isDirectory());
        const candidates = subjectDirs.length > 0 ? subjectDirs : [domainDir];
        for (const sDir of candidates) {
          const tests = findFiles(sDir, (_, n) => n.endsWith('.test.ts'));
          if (tests.length === 0) continue;
          const mod = sDir === domainDir ? domain : basename(sDir);
          const relDir = relative(REPO_ROOT, sDir);
          units.push({
            id: `ts:${domain}/${mod}`,
            kind: 'ts',
            mount: 'Languages',
            module: mod,
            domain,
            tags: ['ts', 'lang:ts', domain, `domain:${domain}`, `ts:${domain}`, 'mount:Languages', `module:${mod}`].sort(),
            inputs: collectInputFiles([relDir]),
            conflictKey: null,
            timeoutSec: 600,
            meta: {dir: relDir, testCount: tests.length},
          });
        }
      } else if (lang === 'c') {
        for (const entry of listDirSorted(domainDir)) {
          const sDir = join(domainDir, entry);
          if (!statSync(sDir).isDirectory()) continue;
          const cFiles = listDirSorted(sDir)
            .filter((f) => f.endsWith('.c'))
            .map((f) => join(sDir, f));
          const testDriver = cFiles.find((f) => basename(f) === 'contrast_test.c' || basename(f) === 'native-test.c');
          const proofFile = cFiles.find((f) => basename(f) === 'proof.c');
          const relDir = relative(REPO_ROOT, sDir);
          const inputs = collectInputFiles([relDir]);
          if (testDriver) {
            units.push({
              id: `c:${domain}/${entry}`,
              kind: 'c',
              mount: 'Languages',
              module: entry,
              domain,
              tags: ['c', 'lang:c', domain, `domain:${domain}`, `c:${domain}`, 'mount:Languages', `module:${entry}`].sort(),
              inputs,
              conflictKey: null,
              timeoutSec: 120,
              meta: {dir: relDir, sources: cFiles.filter((f) => basename(f) !== 'proof.c').map((f) => relative(REPO_ROOT, f))},
            });
          }
          if (proofFile) {
            const implFiles = cFiles.filter((f) => {
              const b = basename(f);
              return b !== 'proof.c' && !b.startsWith('bad_') && !b.endsWith('_test.c') && b !== 'native-test.c';
            });
            units.push({
              id: `cbmc:${domain}/${entry}`,
              kind: 'cbmc',
              mount: 'Languages',
              module: entry,
              domain,
              tags: ['cbmc', 'lang:cbmc', domain, `domain:${domain}`, `cbmc:${domain}`, 'mount:Languages', `module:${entry}`].sort(),
              inputs,
              conflictKey: null,
              timeoutSec: 240,
              meta: {dir: relDir, files: [...implFiles, proofFile].map((f) => relative(REPO_ROOT, f))},
            });
          }
        }
      } else if (lang === 'cpp') {
        for (const entry of listDirSorted(domainDir)) {
          const sDir = join(domainDir, entry);
          if (!statSync(sDir).isDirectory()) continue;
          const driver = ['contrast_test.cpp', 'native-test.cpp']
            .map((f) => join(sDir, f))
            .find((p) => existsSync(p));
          if (!driver) continue;
          const relDir = relative(REPO_ROOT, sDir);
          units.push({
            id: `cpp:${domain}/${entry}`,
            kind: 'cpp',
            mount: 'Languages',
            module: entry,
            domain,
            tags: ['cpp', 'lang:cpp', domain, `domain:${domain}`, `cpp:${domain}`, 'mount:Languages', `module:${entry}`].sort(),
            inputs: collectInputFiles([relDir]),
            conflictKey: null,
            timeoutSec: 120,
            meta: {dir: relDir, driver: relative(REPO_ROOT, driver)},
          });
        }
      } else if (lang === 'rust') {
        const cargoFiles = findFiles(domainDir, (_, n) => n === 'Cargo.toml');
        const crateDirs = new Set(cargoFiles.map((f) => dirname(f)));
        for (const cDir of [...crateDirs].sort()) {
          const relDir = relative(REPO_ROOT, cDir);
          const relSub = relative(domainDir, cDir);
          const mod = basename(cDir);
          units.push({
            id: `rust:${domain}/${relSub}`,
            kind: 'rust',
            mount: 'Languages',
            module: mod,
            domain,
            tags: ['rust', 'lang:rust', domain, `domain:${domain}`, `rust:${domain}`, 'mount:Languages', `module:${mod}`].sort(),
            inputs: collectInputFiles([relDir]),
            conflictKey: relDir,
            timeoutSec: 300,
            meta: {dir: relDir, mode: 'cargo'},
          });
        }
        const standaloneFiles = findFiles(domainDir, (full, n) => {
          if (n !== 'contrast.rs') return false;
          for (const cDir of crateDirs) {
            if (full.startsWith(cDir + '/')) return false;
          }
          return true;
        });
        for (const sFile of standaloneFiles) {
          const sDir = dirname(sFile);
          const relDir = relative(REPO_ROOT, sDir);
          const relSub = relative(domainDir, sDir);
          const mod = basename(sDir);
          units.push({
            id: `rust:${domain}/${relSub}`,
            kind: 'rust',
            mount: 'Languages',
            module: mod,
            domain,
            tags: ['rust', 'lang:rust', domain, `domain:${domain}`, `rust:${domain}`, 'mount:Languages', `module:${mod}`].sort(),
            inputs: collectInputFiles([relDir]),
            conflictKey: null,
            timeoutSec: 180,
            meta: {dir: relDir, mode: 'standalone', file: relative(REPO_ROOT, sFile)},
          });
        }
      } else if (lang === 'go') {
        const modFiles = findFiles(domainDir, (_, n) => n === 'go.mod');
        for (const mf of modFiles) {
          const mDir = dirname(mf);
          const relDir = relative(REPO_ROOT, mDir);
          const relSub = relative(domainDir, mDir);
          const idSuffix = relSub ? `${domain}/${relSub}` : domain;
          const mod = relSub ? basename(mDir) : domain;
          units.push({
            id: `go:${idSuffix}`,
            kind: 'go',
            mount: 'Languages',
            module: mod,
            domain,
            tags: ['go', 'lang:go', domain, `domain:${domain}`, `go:${domain}`, 'mount:Languages', `module:${mod}`].sort(),
            inputs: collectInputFiles([relDir]),
            conflictKey: relDir,
            timeoutSec: 240,
            meta: {dir: relDir},
          });
        }
      }
    }
  }

  return units;
}

export function discoverLeanUnits(): VerificationUnit[] {
  const leanRoot = join(REPO_ROOT, 'packages/lean-models');
  const srcRoot = join(leanRoot, 'DeterministicEngineering');
  if (!existsSync(srcRoot)) return [];

  return findFiles(srcRoot, (_, n) => n.endsWith('.lean')).map((full) => {
    const relFromLean = relative(leanRoot, full);
    const modName = relFromLean.replace(/\.lean$/, '').replaceAll('/', '.');
    const parts = modName.split('.').slice(1).map((p) => p.toLowerCase());
    const tagSet = new Set<string>(['lean', 'lang:lean', 'mount:Lean', 'domain:lean', `module:${modName}`]);
    for (let i = 0; i < parts.length; i++) {
      tagSet.add(`lean.${parts.slice(0, i + 1).join('.')}`);
    }
    return {
      id: `lean:${modName}`,
      kind: 'lean',
      mount: 'Lean',
      module: modName,
      domain: 'lean',
      tags: [...tagSet].sort(),
      inputs: collectInputFiles([
        relative(REPO_ROOT, full),
        'packages/lean-models/lakefile.toml',
        'packages/lean-models/lakefile.lean',
        'packages/lean-models/lean-toolchain',
      ]),
      conflictKey: 'packages/lean-models',
      timeoutSec: 600,
      meta: {modName, file: relative(REPO_ROOT, full)},
    };
  });
}

export function discoverPackageUnits(): VerificationUnit[] {
  const units: VerificationUnit[] = [];
  const rootPkgPath = join(REPO_ROOT, 'package.json');
  if (!existsSync(rootPkgPath)) return units;
  const rootPkg = JSON.parse(readFileSync(rootPkgPath, 'utf8')) as {
    scripts?: Record<string, string>;
  };
  const rootScripts = rootPkg.scripts ?? {};

  const packagesDir = join(REPO_ROOT, 'packages');
  for (const pkgName of listDirSorted(packagesDir)) {
    const pkgDir = join(packagesDir, pkgName);
    const pkgJsonPath = join(pkgDir, 'package.json');
    if (!existsSync(pkgJsonPath)) continue;
    const pkgJson = JSON.parse(readFileSync(pkgJsonPath, 'utf8')) as {
      scripts?: Record<string, string>;
      keywords?: string[];
    };
    const isQuintPkg = pkgName.startsWith('quint');
    const isDefensePkg = Array.isArray(pkgJson.keywords) && pkgJson.keywords.includes('defense');
    const domain = isQuintPkg ? 'quint' : pkgName;
    const kind: UnitKind = isQuintPkg ? 'quint' : 'pkg';
    const relPkgDir = relative(REPO_ROOT, pkgDir);
    const inputs = collectInputFiles([relPkgDir, 'package.json']);

    for (const [scriptName, scriptCmd] of Object.entries(pkgJson.scripts ?? {})) {
      const stepAlias =
        scriptName === 'test:export'
          ? 'export'
          : scriptName === 'test:examples'
            ? 'examples-test'
            : scriptName;
      const isResolverTest = isQuintPkg && scriptName === 'test' && existsSync(join(pkgDir, 'test'));
      const extraTags = isDefensePkg && scriptName === 'test' ? ['defense', 'domain:defense'] : [];
      units.push({
        id: `${kind}:${domain}/${scriptName}`,
        kind,
        mount: 'Packages',
        module: pkgName,
        domain,
        tags: [
          ...new Set([
            kind,
            `lang:${kind}`,
            domain,
            `domain:${domain}`,
            `${kind}:${domain}`,
            'mount:Packages',
            `module:${pkgName}`,
            `step:${scriptName}`,
            `step:${stepAlias}`,
            scriptName,
            stepAlias,
            ...extraTags,
          ]),
        ].sort(),
        inputs,
        conflictKey: relPkgDir,
        timeoutSec: isDefensePkg ? 600 : 300,
        meta: {
          mode: isResolverTest ? 'quint-resolver-tests' : 'pkg-script',
          cwd: relPkgDir,
          scriptName,
          scriptCmd,
        },
      });
    }
  }

  for (const [scriptName, scriptCmd] of Object.entries(rootScripts)) {
    if (scriptName.startsWith('example:')) {
      const ownerMatch = /packages\/([^/\s]+)/.exec(scriptCmd);
      const owner = ownerMatch ? ownerMatch[1]! : 'render';
      const relOwnerDir = `packages/${owner}`;
      units.push({
        id: `pkg:${owner}/${scriptName}`,
        kind: 'pkg',
        mount: 'Packages',
        module: owner,
        domain: owner,
        tags: [
          'pkg',
          'lang:pkg',
          owner,
          `domain:${owner}`,
          `pkg:${owner}`,
          'mount:Packages',
          `module:${owner}`,
          'step:examples',
          'examples',
          `step:${scriptName}`,
          scriptName,
        ].sort(),
        inputs: collectInputFiles([relOwnerDir, 'package.json']),
        conflictKey: relOwnerDir,
        timeoutSec: 180,
        meta: {mode: 'root-script', scriptName, scriptCmd},
      });
    } else if (/^(fleet|mbt):/.test(scriptName)) {
      const [verb, target] = scriptName.split(':') as [string, string];
      const domain = target;
      const kind: UnitKind = domain === 'quint' ? 'quint' : 'pkg';
      units.push({
        id: `${kind}:${domain}/${verb}`,
        kind,
        mount: 'Packages',
        module: scriptName,
        domain,
        tags: [
          kind,
          `lang:${kind}`,
          domain,
          `domain:${domain}`,
          `${kind}:${domain}`,
          'mount:Packages',
          `step:${verb}`,
          verb,
          scriptName,
        ].sort(),
        inputs: collectInputFiles(['packages/quint-models', 'packages/quint-modules-resolver', 'package.json']),
        conflictKey: `root:${domain}`,
        timeoutSec: 600,
        meta: {mode: 'root-script', scriptName, scriptCmd},
      });
    }
  }

  return units;
}

export function discoverAllUnits(): VerificationUnit[] {
  return [
    ...discoverYuanxuUnits(),
    ...discoverPolyglotUnits(),
    ...discoverLeanUnits(),
    ...discoverPackageUnits(),
  ];
}
