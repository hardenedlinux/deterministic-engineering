#!/usr/bin/env bun
// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {createRequire} from 'node:module';
import {basename, dirname, resolve} from 'node:path';
import {
  fileSourceResolver,
  newIdGenerator,
  parsePhase1fromText,
  parsePhase2sourceResolution,
  parsePhase3importAndNameResolution,
  parsePhase4toposort,
} from '@informalsystems/quint';
import {packageSourceResolver} from './resolver.ts';
import {executePlan} from './plan.ts';
import {composeQuintFiles, expandExtendedQntFile, writeExpandedQntFile} from './compose.ts';
import {auditMbtCoverage, runFleetPlans} from './mbt.ts';
import {probeGuardNecessity} from './guard-probe.ts';
import {discoverInstalledQuintModels, verifyInstalledQuintPackages} from './pkg.ts';

const req = createRequire(import.meta.url);
const quintPkg = req.resolve('@informalsystems/quint/package.json');
const quintReq = createRequire(quintPkg);
const cliCommands = quintReq('./dist/src/cliCommands.js');
const cliHelpers = quintReq('./dist/src/cliHelpers.js');
const apalache = quintReq('./dist/src/apalache.js');
const {version: quintVersion} = quintReq('./dist/src/version.js');
const {left, right} = quintReq('@sweet-monads/either');
const {just, none} = quintReq('@sweet-monads/maybe');

interface ParsedArgs {
  command: string;
  input: string;
  main?: string;
  seed?: string | bigint;
  maxSamples?: number;
  maxSteps?: number;
  invariant?: string;
  invariants?: string[];
  inductiveInvariant?: string;
  step?: string;
  init?: string;
  backend?: string;
  verbosity: number;
  out?: string;
  outItf?: string;
  match?: string;
  apalacheVersion?: string;
  apalacheConfig?: string;
  tlcConfig?: string;
  randomTransitions?: boolean;
  serverEndpoint?: {hostname: string; port: number};
  mbt?: boolean;
  nTraces?: number;
  witnesses?: string[];
  hide?: string[];
}

function requireOptValue(tokens: string[], idx: number, eq: number, key: string): {val: string; nextIdx: number} {
  if (eq >= 0) {
    const v = tokens[idx]!.slice(eq + 1);
    if (v.length === 0) {
      console.error(`Option ${key} requires a non-empty value`);
      process.exit(2);
    }
    return {val: v, nextIdx: idx};
  }
  const next = tokens[idx + 1];
  if (next === undefined || next.length === 0) {
    console.error(`Option ${key} requires a value`);
    process.exit(2);
  }
  return {val: next, nextIdx: idx + 1};
}

function parseFiniteNumberOpt(key: string, raw: string): number {
  const n = Number(raw);
  if (!Number.isFinite(n)) {
    console.error(`Option ${key} requires a finite number, got: ${raw}`);
    process.exit(2);
  }
  return n;
}

function parseCliArgs(argv: string[]): ParsedArgs {
  if (argv[0] === '--version' || argv[0] === '-v') {
    console.log(quintVersion);
    process.exit(0);
  }
  const [command, input, ...rest] = argv;
  if (!command || !input) {
    console.error('Usage: quint-modules-resolver <parse|typecheck|test|run|verify|run-plan|run-fleet|mbt-audit|compose|expand|list|verify-deps> <input> [options]');
    process.exit(2);
  }
  const args: ParsedArgs = {command, input, verbosity: 2};
  let rawServerEndpoint = 'localhost:8822';
  for (let i = 0; i < rest.length; i++) {
    const token = rest[i]!;
    if (token === '--mbt') {
      args.mbt = true;
      continue;
    }
    const eq = token.indexOf('=');
    const key = eq >= 0 ? token.slice(0, eq) : token;
    const val = eq >= 0 ? token.slice(eq + 1) : rest[++i];
    switch (key) {
      case '--main': args.main = val; break;
      case '--seed': args.seed = val; break;
      case '--max-samples': args.maxSamples = Number(val); break;
      case '--max-steps': args.maxSteps = Number(val); break;
      case '--invariant': args.invariant = val; break;
      case '--invariants':
        args.invariants = [...(args.invariants ?? []), ...(val ? val.split(',').filter(Boolean) : [])];
        break;
      case '--inductive-invariant': args.inductiveInvariant = val; break;
      case '--step': args.step = val; break;
      case '--init': args.init = val; break;
      case '--backend': args.backend = val; break;
      case '--verbosity': args.verbosity = Number(val); break;
      case '--out': args.out = val; break;
      case '--out-itf': args.outItf = val; break;
      case '--match': args.match = val; break;
      case '--mbt': args.mbt = val !== 'false'; break;
      case '--n-traces': args.nTraces = Number(val); break;
      case '--witnesses':
        args.witnesses = [...(args.witnesses ?? []), ...(val ? val.split(',').filter(Boolean) : [])];
        break;
      case '--hide':
        args.hide = [...(args.hide ?? []), ...(val ? val.split(',').filter(Boolean) : [])];
        break;
      case '--apalache-version': args.apalacheVersion = val; break;
      case '--apalache-config': args.apalacheConfig = val; break;
      case '--tlc-config': args.tlcConfig = val; break;
      case '--random-transitions': args.randomTransitions = val !== 'false'; break;
      case '--server-endpoint': rawServerEndpoint = val ?? rawServerEndpoint; break;
      default:
        console.error(`Unknown option: ${token}`);
        process.exit(2);
    }
  }
  if (command === 'test') {
    if (args.maxSamples === undefined) {
      args.maxSamples = args.seed !== undefined ? 1 : 10000;
    }
    if (typeof args.seed === 'string') {
      args.seed = BigInt(args.seed);
    }
  }
  if (command === 'run') {
    args.init ??= 'init';
    args.step ??= 'step';
    args.invariants ??= [];
    args.witnesses ??= [];
    args.hide ??= [];
    args.maxSamples ??= 100;
    args.maxSteps ??= 20;
    args.nTraces ??= 1;
    args.mbt ??= false;
    args.backend ??= 'typescript';
    if (typeof args.seed === 'string') {
      args.seed = BigInt(args.seed);
    }
  }
  if (command === 'verify') {
    args.init ??= 'init';
    args.step ??= 'step';
    args.invariants ??= [];
    args.maxSteps ??= 10;
    args.randomTransitions ??= false;
    args.backend ??= 'apalache';
    args.apalacheVersion ??= apalache.DEFAULT_APALACHE_VERSION_TAG;
    const parsedEndpoint = apalache.parseServerEndpoint(rawServerEndpoint);
    if (parsedEndpoint.isLeft()) {
      console.error(parsedEndpoint.value);
      process.exit(2);
    }
    args.serverEndpoint = parsedEndpoint.value;
  }
  return args;
}

async function parseWithPackages(args: ParsedArgs) {
  const fullPath = resolve(process.cwd(), args.input);
  let text: string;
  try {
    text = expandExtendedQntFile(fullPath).expandedText;
  } catch (err) {
    return left({
      msg: `file ${args.input} could not be opened/expanded due to ${String(err)}`,
      stage: {stage: 'loading', args, errors: [], sourceCode: new Map()},
    });
  }
  const sourceCode = new Map([[fullPath, text]]);
  const idGen = newIdGenerator();
  const phase1 = parsePhase1fromText(idGen, text, fullPath);
  const defaultModuleName = phase1.modules.length === 1 ? just(phase1.modules[0]!.name) : none();
  const resolver = packageSourceResolver(sourceCode);
  const mainLookup = fileSourceResolver(sourceCode).lookupPath(dirname(fullPath), basename(fullPath));
  const phase2 = parsePhase2sourceResolution(idGen, resolver, mainLookup, phase1);
  const phase3 = parsePhase3importAndNameResolution(phase2);
  const phase4 = parsePhase4toposort(phase3);
  const stage = {stage: 'parsing', args, path: fullPath, sourceCode, warnings: [], ...phase4, defaultModuleName, idGen};
  if (phase4.errors.length > 0) {
    const errors = phase4.errors.map(cliHelpers.mkErrorMessage(phase4.sourceMap));
    return left({msg: 'parsing failed', stage: {...stage, errors}});
  }
  return right(stage);
}

export async function runCli(argv: string[]) {
  if (argv[0] === 'list') {
    let jsonOut = false;
    for (const tok of argv.slice(1)) {
      if (tok === '--json') jsonOut = true;
      else {
        console.error(`Unknown list option: ${tok}`);
        process.exit(2);
      }
    }
    const models = discoverInstalledQuintModels(process.cwd());
    if (jsonOut) {
      console.log(JSON.stringify(models, null, 2));
    } else {
      for (const m of models) {
        console.log(`${m.bareSpecifier} (${m.modelIdentity}, quint@${m.quintVersion})`);
      }
      console.log(`Total: ${models.length} installed Quint model(s)`);
    }
    return;
  }
  if (argv[0] === 'verify-deps') {
    if (argv.length > 1) {
      console.error(`Unknown verify-deps option: ${argv[1]}`);
      process.exit(2);
    }
    const res = verifyInstalledQuintPackages(process.cwd(), quintVersion);
    console.log(`DEPS-OK verified ${res.verified} installed Quint model(s) (quint@${quintVersion})`);
    return;
  }
  if (argv[0] === 'compose') {
    const baseSpec = argv[1];
    const overlayPath = argv[2];
    let outQnt: string | undefined;
    let outPlan: string | undefined;
    for (let i = 3; i < argv.length; i++) {
      const tok = argv[i]!;
      const eq = tok.indexOf('=');
      const key = eq >= 0 ? tok.slice(0, eq) : tok;
      if (key === '--out') {
        const parsed = requireOptValue(argv, i, eq, key);
        outQnt = parsed.val;
        i = parsed.nextIdx;
      } else if (key === '--plan') {
        const parsed = requireOptValue(argv, i, eq, key);
        outPlan = parsed.val;
        i = parsed.nextIdx;
      } else {
        console.error(`Unknown compose option: ${tok}`);
        process.exit(2);
      }
    }
    if (!baseSpec || !overlayPath || !outQnt) {
      console.error('Usage: quint-modules-resolver compose <base.qnt|bare-spec> <overlay.qnt> --out <Derived.qnt> [--plan <plan.json>]');
      process.exit(2);
    }
    const mod = composeQuintFiles(baseSpec, overlayPath, outQnt, outPlan);
    console.log(`COMPOSE-OK ${mod.name} -> ${outQnt}${outPlan ? ` (+ ${outPlan})` : ''}`);
    return;
  }
  if (argv[0] === 'expand') {
    const targetPath = argv[1];
    if (!targetPath) {
      console.error('Usage: quint-modules-resolver expand <Model.qnt> [--out <Expanded.qnt>]');
      process.exit(2);
    }
    let outQnt: string | undefined;
    for (let i = 2; i < argv.length; i++) {
      const tok = argv[i]!;
      const eq = tok.indexOf('=');
      const key = eq >= 0 ? tok.slice(0, eq) : tok;
      if (key === '--out') {
        const parsed = requireOptValue(argv, i, eq, key);
        outQnt = parsed.val;
        i = parsed.nextIdx;
      } else {
        console.error(`Unknown expand option: ${tok}`);
        process.exit(2);
      }
    }
    if (outQnt) {
      const res = writeExpandedQntFile(targetPath, outQnt);
      const label = res.module ? `${res.module.name} (${res.chain.join(' -> ')})` : basename(targetPath);
      console.log(`EXPAND-OK ${label} -> ${outQnt}`);
    } else {
      const res = expandExtendedQntFile(targetPath);
      process.stdout.write(res.expandedText);
    }
    return;
  }
  if (argv[0] === 'run-plan') {
    const targetPath = argv[1];
    if (!targetPath) {
      console.error('Usage: quint-modules-resolver run-plan <Model.qnt|plan.json> [--verify]');
      process.exit(2);
    }
    let verify = false;
    for (const tok of argv.slice(2)) {
      if (tok === '--verify') {
        verify = true;
      } else {
        console.error(`Unknown run-plan option: ${tok}`);
        process.exit(2);
      }
    }
    const summary = executePlan(targetPath, {verify});
    console.log(`PLAN-OK ${targetPath} (passed=${summary.passed}, skipped=${summary.skipped}, verify=${verify})`);
    return;
  }
  if (argv[0] === 'guard-probe') {
    const targetPath = argv[1];
    if (!targetPath) {
      console.error('Usage: quint-modules-resolver guard-probe <Model.qnt> --action=<name> --guard-expr=<expr> [--fallback=<expr>] [--main=<mod>] [--invariant=<inv>] [--max-steps=6] [--json]');
      process.exit(2);
    }
    let action: string | undefined;
    let guardExpr: string | undefined;
    let fallbackExpr: string | undefined;
    let main: string | undefined;
    let invariant: string | undefined;
    let maxSteps: number | undefined;
    let jsonOut = false;
    for (let i = 2; i < argv.length; i++) {
      const tok = argv[i]!;
      if (tok === '--json') {
        jsonOut = true;
        continue;
      }
      const eq = tok.indexOf('=');
      const key = eq >= 0 ? tok.slice(0, eq) : tok;
      if (!['--action', '--guard-expr', '--fallback', '--main', '--invariant', '--max-steps'].includes(key)) {
        console.error(`Unknown guard-probe option: ${tok}`);
        process.exit(2);
      }
      const parsed = requireOptValue(argv, i, eq, key);
      const val = parsed.val;
      i = parsed.nextIdx;
      if (key === '--action') action = val;
      else if (key === '--guard-expr') guardExpr = val;
      else if (key === '--fallback') fallbackExpr = val;
      else if (key === '--main') main = val;
      else if (key === '--invariant') invariant = val;
      else if (key === '--max-steps') maxSteps = parseFiniteNumberOpt(key, val);
    }
    if (!action || !guardExpr) {
      console.error('guard-probe requires --action=<name> and --guard-expr=<expr>');
      process.exit(2);
    }
    const report = probeGuardNecessity(targetPath, {
      action,
      guardExpr,
      fallbackExpr,
      main,
      invariant,
      maxSteps,
    });
    if (jsonOut) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(
        `GUARD-PROBE ${report.module}.${report.action} classification=${report.classification} counterexample=${report.counterexampleFound} maxSteps=${report.maxSteps} (${report.durationMs}ms)`,
      );
    }
    return;
  }
  if (argv[0] === 'mbt-audit') {
    const targetPath = argv[1];
    if (!targetPath) {
      console.error('Usage: quint-modules-resolver mbt-audit <Model.qnt> [--main=<mod>] [--invariant=<inv>] [--n-traces=10] [--max-steps=12] [--max-samples=<n>] [--seed=7] [--min-coverage=0.5] [--out-dir=<dir>] [--json]');
      process.exit(2);
    }
    let main: string | undefined;
    let invariant: string | undefined;
    let nTraces: number | undefined;
    let maxSteps: number | undefined;
    let maxSamples: number | undefined;
    let seed: string | undefined;
    let minCoverage: number | undefined;
    let outDir: string | undefined;
    let jsonOut = false;
    for (let i = 2; i < argv.length; i++) {
      const tok = argv[i]!;
      if (tok === '--json') {
        jsonOut = true;
        continue;
      }
      const eq = tok.indexOf('=');
      const key = eq >= 0 ? tok.slice(0, eq) : tok;
      if (!['--main', '--invariant', '--n-traces', '--max-steps', '--max-samples', '--seed', '--min-coverage', '--out-dir'].includes(key)) {
        console.error(`Unknown mbt-audit option: ${tok}`);
        process.exit(2);
      }
      const parsed = requireOptValue(argv, i, eq, key);
      const val = parsed.val;
      i = parsed.nextIdx;
      if (key === '--main') main = val;
      else if (key === '--invariant') invariant = val;
      else if (key === '--n-traces') nTraces = parseFiniteNumberOpt(key, val);
      else if (key === '--max-steps') maxSteps = parseFiniteNumberOpt(key, val);
      else if (key === '--max-samples') maxSamples = parseFiniteNumberOpt(key, val);
      else if (key === '--seed') seed = val;
      else if (key === '--min-coverage') minCoverage = parseFiniteNumberOpt(key, val);
      else if (key === '--out-dir') outDir = val;
    }
    const report = auditMbtCoverage(targetPath, {
      main,
      invariant,
      nTraces,
      maxSteps,
      maxSamples,
      seed,
      minCoverage,
      outDir,
    });
    if (jsonOut) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      const pct = (report.actionCoverage * 100).toFixed(1);
      const outNote = report.outDir ? ` outDir=${report.outDir}` : '';
      console.log(
        `MBT-AUDIT-${report.passed ? 'OK' : 'FAIL'} ${report.module} coverage=${report.coveredActions.length}/${report.declaredStepActions.length} (${pct}%) traces=${report.tracesGenerated} transitions=${report.totalTransitions} uniqueStates=${report.uniqueStates}${outNote}`,
      );
      if (report.uncoveredActions.length > 0) {
        console.log(`  uncovered: ${report.uncoveredActions.join(', ')}`);
      }
    }
    if (!report.passed) {
      process.exit(1);
    }
    return;
  }
  if (argv[0] === 'run-fleet') {
    const rootDir = argv[1];
    if (!rootDir) {
      console.error('Usage: quint-modules-resolver run-fleet <dir> [--domain=engineering|threat] [--subdomain=<csv>] [--cache=<dir>] [--verify] [--mbt-audit] [--min-coverage=0.75] [--n-traces=12] [--seed=7] [--concurrency=4] [--json]');
      process.exit(2);
    }
    let domain: string | undefined;
    let subdomain: string | undefined;
    let cacheDir: string | undefined;
    let concurrency: number | undefined;
    let minCoverage: number | undefined;
    let nTraces: number | undefined;
    let seed: string | undefined;
    let verify = false;
    let mbtAudit = false;
    let jsonOut = false;
    for (let i = 2; i < argv.length; i++) {
      const tok = argv[i]!;
      if (tok === '--verify') {
        verify = true;
        continue;
      }
      if (tok === '--mbt-audit') {
        mbtAudit = true;
        continue;
      }
      if (tok === '--json') {
        jsonOut = true;
        continue;
      }
      const eq = tok.indexOf('=');
      const key = eq >= 0 ? tok.slice(0, eq) : tok;
      if (!['--domain', '--subdomain', '--cache', '--concurrency', '--min-coverage', '--n-traces', '--seed'].includes(key)) {
        console.error(`Unknown run-fleet option: ${tok}`);
        process.exit(2);
      }
      const parsed = requireOptValue(argv, i, eq, key);
      const val = parsed.val;
      i = parsed.nextIdx;
      if (key === '--domain') domain = val;
      else if (key === '--subdomain') subdomain = val;
      else if (key === '--cache') cacheDir = val;
      else if (key === '--concurrency') concurrency = parseFiniteNumberOpt(key, val);
      else if (key === '--min-coverage') minCoverage = parseFiniteNumberOpt(key, val);
      else if (key === '--n-traces') nTraces = parseFiniteNumberOpt(key, val);
      else if (key === '--seed') seed = val;
    }
    const report = await runFleetPlans(rootDir, {
      domain,
      subdomain,
      cacheDir,
      verify,
      mbtAudit,
      minCoverage,
      nTraces,
      seed,
      concurrency,
    });
    if (jsonOut) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      const modeTag = report.mbtAudit
        ? ` mbtAudit=true minCov=${((report.minActionCoverage ?? 1) * 100).toFixed(1)}% avgCov=${((report.avgActionCoverage ?? 1) * 100).toFixed(1)}%`
        : ` verify=${report.verify}`;
      const cacheTag = cacheDir ? ` cached=${report.cached ?? 0}` : '';
      console.log(
        `FLEET-${report.failed === 0 ? 'OK' : 'FAIL'} passed=${report.passed}/${report.total}${cacheTag} skipped=${report.skipped} failed=${report.failed}${modeTag} concurrency=${report.concurrency} (${report.durationMs}ms)`,
      );
      for (const r of report.results) {
        if (!r.passed) {
          console.error(`  FAIL ${r.file}:\n${r.output}`);
        }
      }
    }
    if (report.failed > 0) {
      process.exit(1);
    }
    return;
  }
  const args = parseCliArgs(argv);
  let result = await parseWithPackages(args);
  if (args.command === 'typecheck' || args.command === 'test' || args.command === 'run' || args.command === 'verify') {
    result = await result.asyncChain(cliCommands.typecheck);
  }
  if (args.command === 'test') {
    result = await result.asyncChain(cliCommands.runTests);
  } else if (args.command === 'run') {
    result = await result.asyncChain(cliCommands.runSimulator);
  } else if (args.command === 'verify') {
    result = await result.asyncChain(cliCommands.compile);
    result = await result.asyncChain(cliCommands.verifySpec);
  } else if (args.command !== 'parse' && args.command !== 'typecheck') {
    console.error(`Unsupported command: ${args.command}`);
    process.exit(2);
  }
  cliCommands.outputResult(result);
}

if (import.meta.main) {
  await runCli(process.argv.slice(2));
}
