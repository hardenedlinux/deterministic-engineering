// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {
  AeadPartitionKey,
  assertM1Persistable,
  CapabilityPartitionedAeadStore,
  ContentAddressedKvStore,
  LiveM3Capability,
} from '../src/durable-merkle-store.ts';
import {DurableAgentSagaEngine, LinearBudgetTree} from '../src/durable-saga-budget.ts';

describe('Merkle/AEAD Store & Saga/Budget Red-Team Hardening (BUG-R63 / BUG-R64)', () => {
  test('BUG-R63: assertM1Persistable blocks Map/Set/Symbol/non-enumerable M3 leaks & cycles; canonicalJson handles undefined; AEAD blocks tag truncation & AAD delimiter collision', () => {
    const cap = new LiveM3Capability('cap-r63', 'scope:prod', 1);

    // Exploit 1: Hiding M3 capability in Map, Set, Symbol property, or non-enumerable property MUST throw!
    expect(() => assertM1Persistable(new Map([['k', cap]]))).toThrow(/R3 ReachabilityLeakError/);
    expect(() => assertM1Persistable(new Set([cap]))).toThrow(/R3 ReachabilityLeakError/);
    expect(() => assertM1Persistable({[Symbol('hidden')]: cap})).toThrow(/R3 ReachabilityLeakError/);
    const nonEnum: Record<string, unknown> = {};
    Object.defineProperty(nonEnum, 'secretCap', {value: cap, enumerable: false});
    expect(() => assertM1Persistable(nonEnum)).toThrow(/R3 ReachabilityLeakError/);

    // Exploit 2: Cyclic object graph MUST throw cleanly (no stack overflow)
    const cyc: Record<string, unknown> = {ok: 1};
    cyc.self = cyc;
    expect(() => assertM1Persistable(cyc)).toThrow(/cyclic object graph/);

    // Exploit 3: `undefined` fields/array elements in canonicalJson MUST round-trip cleanly through getBlob
    const kv = new ContentAddressedKvStore();
    const h = kv.putBlob('undef-test', {a: 1, b: undefined, arr: [1, undefined, 3]}, []);
    const back = kv.getBlob<{a: number; arr: Array<number | null>}>(h);
    expect(back.payload).toEqual({a: 1, arr: [1, null, 3]});

    // Exploit 4: AES-256-GCM truncated authTag (4 bytes instead of 16 bytes) MUST be refused!
    const keyBuf = Buffer.alloc(32, 0x42);
    const keyA = new AeadPartitionKey('tenantA:row1', keyBuf);
    // Mutating caller keyBuf after construction MUST NOT corrupt keyA!
    keyBuf.fill(0x00);
    const keyB = new AeadPartitionKey('tenantA', Buffer.alloc(32, 0x42));
    const store = new CapabilityPartitionedAeadStore();
    const row = store.putEncryptedRow(keyA, 'x', {secret: 'alpha'});
    expect(store.getEncryptedRow(keyA, 'tenantA:row1', 'x')).toEqual({
      kind: 'Proven',
      value: {secret: 'alpha'},
    });

    // Inject truncated 4-byte authTag -> MUST be refused even though OpenSSL accepts short GCM tags by default!
    store.injectRawRowForTest('tenantA:row1', 'x-short-tag', {
      ...row,
      rowKey: 'x-short-tag',
      authTagHex: row.authTagHex.slice(0, 8),
    });
    expect(store.getEncryptedRow(keyA, 'tenantA:row1', 'x-short-tag')).toEqual({
      kind: 'Refuted',
      reason: 'aead-integrity-or-aad-tamper',
    });

    // Exploit 5: Cross-partition AAD delimiter collision (`tenantA:row1` + `x` vs `tenantA` + `row1:x`)
    // MUST fail because AAD is length-prefixed!
    store.injectRawRowForTest('tenantA', 'row1:x', {
      ...row,
      partitionId: 'tenantA',
      rowKey: 'row1:x',
    });
    expect(store.getEncryptedRow(keyB, 'tenantA', 'row1:x')).toEqual({
      kind: 'Refuted',
      reason: 'aead-integrity-or-aad-tamper',
    });
  });

  test('BUG-R64: durable-saga-budget blocks duplicate sagaId overwrite, duplicate stepId, invalid costUnits, empty reconciliation proof & post-rollback re-execution', () => {
    const kv = new ContentAddressedKvStore();
    const budget = new LinearBudgetTree('coord', 100);
    const engine = new DurableAgentSagaEngine(kv, budget);

    // Exploit 1: Duplicate stepId & invalid costUnits rejected at registration
    expect(
      engine.registerSaga('bad-dup-step', [
        {
          stepId: 's1',
          agentId: 'coord',
          reversibility: 'ReadOnlyIdempotent',
          costUnits: 1,
          executeForward: () => ({kind: 'Committed', externalReceiptId: 'r1'}),
        },
        {
          stepId: 's1',
          agentId: 'coord',
          reversibility: 'ReadOnlyIdempotent',
          costUnits: 1,
          executeForward: () => ({kind: 'Committed', externalReceiptId: 'r2'}),
        },
      ]),
    ).toEqual({kind: 'Refuted', reason: 'duplicate-step-id'});

    expect(
      engine.registerSaga('bad-cost', [
        {
          stepId: 's1',
          agentId: 'coord',
          reversibility: 'ReadOnlyIdempotent',
          costUnits: Number.NaN,
          executeForward: () => ({kind: 'Committed', externalReceiptId: 'r1'}),
        },
      ]),
    ).toEqual({kind: 'Refuted', reason: 'invalid-step-cost'});

    // Exploit 2: Silent overwrite of already-registered pivoted saga MUST be refused!
    expect(
      engine.registerSaga('saga-pivot', [
        {
          stepId: 'piv',
          agentId: 'coord',
          reversibility: 'PivotIrreversible',
          costUnits: 10,
          executeForward: () => ({kind: 'Committed', externalReceiptId: 'p1'}),
        },
      ]).kind,
    ).toBe('Registered');
    expect(engine.runSaga('saga-pivot').kind).toBe('Completed');
    expect(
      engine.registerSaga('saga-pivot', [
        {
          stepId: 'new-step',
          agentId: 'coord',
          reversibility: 'ReadOnlyIdempotent',
          costUnits: 1,
          executeForward: () => ({kind: 'Committed', externalReceiptId: 'x'}),
        },
      ]),
    ).toEqual({kind: 'Refuted', reason: 'duplicate-saga-id'});
    // Pivot protection remains intact!
    expect(engine.attemptBackwardRollback('saga-pivot', 'attack')).toEqual({
      kind: 'Refuted',
      reason: 'rollback-forbidden-past-pivot',
    });

    // Exploit 3: Reconciling PendingUnknownEffect with whitespace-only proof MUST be refused!
    engine.registerSaga('saga-unknown', [
      {
        stepId: 'u1',
        agentId: 'coord',
        reversibility: 'PivotIrreversible',
        costUnits: 5,
        executeForward: () => ({kind: 'UnknownTimeout', intentDigest: 'int-1'}),
      },
    ]);
    expect(engine.runSaga('saga-unknown').kind).toBe('PendingUnknownEffect');
    expect(engine.reconcileUnknownEffect('saga-unknown', 'NotApplied', '   ')).toEqual({
      kind: 'Refuted',
      reason: 'missing-reconciliation-proof',
    });

    // Exploit 4: Calling `runSaga` again after `CompensatedRollback` MUST NOT re-execute forward steps!
    let step2Calls = 0;
    engine.registerSaga('saga-rb', [
      {
        stepId: 'c1',
        agentId: 'coord',
        reversibility: 'Compensable',
        costUnits: 5,
        compensatorActionName: 'undo-c1',
        executeForward: () => ({kind: 'Committed', externalReceiptId: 'c1-ok'}),
        executeCompensate: () => ({compensated: true}),
      },
      {
        stepId: 'c2',
        agentId: 'coord',
        reversibility: 'Compensable',
        costUnits: 5,
        compensatorActionName: 'undo-c2',
        executeForward: () => {
          step2Calls++;
          return step2Calls === 1
            ? {kind: 'FailedCleanly', errorCode: 'transient-fail'}
            : {kind: 'Committed', externalReceiptId: 'should-never-run'};
        },
        executeCompensate: () => ({compensated: true}),
      },
    ]);
    const firstRun = engine.runSaga('saga-rb');
    expect(firstRun.kind).toBe('CompensatedRollback');
    const secondRun = engine.runSaga('saga-rb');
    expect(secondRun).toMatchObject({
      kind: 'CompensatedRollback',
      failureReason: 'saga-already-rolled-back',
    });
    expect(step2Calls).toBe(1);
  });
});
