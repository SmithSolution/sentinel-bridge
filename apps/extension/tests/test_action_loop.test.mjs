// Unit tests for Bounded Action Loop

import { strict as assert } from 'node:assert';
import { test, describe } from 'node:test';

import { ActionLoop } from '../src/lib/action_loop.js';

describe('action_loop.js - Bounded Action Loop & Safety Guards', () => {
  const mockPlan = [
    { action: 'read_page', reasoning: 'Step 1' },
    { action: 'screenshot', reasoning: 'Step 2' },
    { action: 'read_page', reasoning: 'Step 3' }
  ];

  test('respects maxSteps bound and halts when reached', async () => {
    let executedCount = 0;
    const loop = new ActionLoop({
      maxSteps: 2,
      executor: async () => { executedCount++; return { success: true }; }
    });

    const res = await loop.run(mockPlan, { state: { armed: true, armedUntil: Date.now() + 60000 } });
    assert.equal(res.status, 'MAX_STEPS_REACHED');
    assert.equal(res.executedSteps, 2);
    assert.equal(executedCount, 2);
  });

  test('respects maxDurationMs bound and times out', async () => {
    const loop = new ActionLoop({
      maxDurationMs: 1000, // Minimum clamped duration (1s)
      executor: async () => {
        await new Promise(r => setTimeout(r, 1050));
        return { success: true };
      }
    });

    const res = await loop.run(mockPlan, { state: { armed: true, armedUntil: Date.now() + 60000 } });
    assert.equal(res.status, 'TIMEOUT');
    assert.ok(res.error.includes('max duration'));
  });

  test('halts immediately when kill switch is engaged', async () => {
    let executed = 0;
    const loop = new ActionLoop({
      executor: async () => { executed++; return { success: true }; }
    });

    const res = await loop.run(mockPlan, {
      state: { armed: true, armedUntil: Date.now() + 60000, killSwitch: true }
    });

    assert.equal(res.status, 'ABORTED');
    assert.equal(executed, 0);
    assert.ok(res.error.includes('Kill Switch'));
  });

  test('dry-run mode does not call executor and marks results simulated', async () => {
    let executed = 0;
    const loop = new ActionLoop({
      dryRun: true,
      executor: async () => { executed++; return { success: true }; }
    });

    const res = await loop.run(mockPlan, {
      state: { armed: true, armedUntil: Date.now() + 60000 }
    });

    assert.equal(res.status, 'COMPLETED');
    assert.equal(res.executedSteps, 3);
    assert.equal(executed, 0); // Executor was never called!
    assert.equal(res.results[0].simulated, true);
    assert.equal(res.results[0].status, 'DRY_RUN');
  });

  test('halts when dangerous action encountered while disarmed', async () => {
    const dangerousPlan = [
      { action: 'click', target: '#submit-btn' }
    ];

    const loop = new ActionLoop();
    const res = await loop.run(dangerousPlan, {
      state: { armed: false } // Disarmed!
    });

    assert.equal(res.status, 'DISARMED_HALT');
    assert.ok(res.error.includes('Operator is disarmed'));
  });

  test('step-by-step approval requests confirmation and halts if rejected', async () => {
    const dangerousPlan = [
      { action: 'click', target: '#buy-now' }
    ];

    let approvalRequested = false;
    const loop = new ActionLoop({
      stepApproval: true,
      requestApproval: async (_action, _target) => {
        approvalRequested = true;
        return false; // User clicks cancel!
      }
    });

    const res = await loop.run(dangerousPlan, {
      state: { armed: true, armedUntil: Date.now() + 60000 }
    });

    assert.equal(approvalRequested, true);
    assert.equal(res.status, 'REJECTED_BY_OPERATOR');
    assert.ok(res.error.includes('rejected by operator'));
  });

  test('fails closed with APPROVAL_REQUIRED when stepApproval is true and requestApproval is omitted', async () => {
    let executed = false;
    const loop = new ActionLoop({
      stepApproval: true,
      executor: async () => { executed = true; return { success: true }; }
    });

    const res = await loop.run(
      [{ action: 'click', target: '#buy-now' }],
      { state: { armed: true, armedUntil: Date.now() + 60000 } }
    );

    assert.equal(executed, false);
    assert.equal(res.status, 'APPROVAL_REQUIRED');
    assert.equal(res.executedSteps, 0);
  });

  test('fails closed with APPROVAL_REQUIRED when stepApproval is false without explicit confirmation', async () => {
    let executed = false;
    const loop = new ActionLoop({
      stepApproval: false,
      executor: async () => { executed = true; return { success: true }; }
    });

    const res = await loop.run(
      [{ action: 'navigate', target: 'https://example.com' }],
      { state: { armed: true, armedUntil: Date.now() + 60000 } }
    );

    assert.equal(executed, false);
    assert.equal(res.status, 'APPROVAL_REQUIRED');
  });

  test('rejects malformed or unlisted step.action with INVALID_ACTION', async () => {
    let executed = false;
    const loop = new ActionLoop({
      executor: async () => { executed = true; return { success: true }; }
    });

    const malformed = await loop.run([{ target: '#x' }], { state: { armed: true, armedUntil: Date.now() + 60000 } });
    assert.equal(malformed.status, 'INVALID_ACTION');
    assert.equal(executed, false);

    const unlisted = await loop.run([{ action: 'eval_arbitrary' }], { state: { armed: true, armedUntil: Date.now() + 60000 } });
    assert.equal(unlisted.status, 'INVALID_ACTION');
    assert.equal(executed, false);
  });

  test('clamps out-of-range and non-finite maxSteps and maxDurationMs', () => {
    const tooHigh = new ActionLoop({ maxSteps: 999, maxDurationMs: 9999999 });
    assert.equal(tooHigh.maxSteps, 50);
    assert.equal(tooHigh.maxDurationMs, 300000);

    const tooLow = new ActionLoop({ maxSteps: 0, maxDurationMs: 5 });
    assert.equal(tooLow.maxSteps, 10); // non-positive falls back to default 10
    assert.equal(tooLow.maxDurationMs, 1000); // clamped to min 1000ms

    const badNums = new ActionLoop({ maxSteps: NaN, maxDurationMs: Infinity });
    assert.equal(badNums.maxSteps, 10);
    assert.equal(badNums.maxDurationMs, 60000);
  });
});
