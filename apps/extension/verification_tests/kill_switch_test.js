import test from 'node:test';
import assert from 'node:assert/strict';
import { ActionLoop } from '../src/lib/action_loop.js';
import { isOperatorArmed } from '../src/lib/security.js';

const armedState = () => ({
  armed: true,
  armedUntil: Date.now() + 60000,
  killSwitch: false
});

test('ActionLoop aborts immediately when killSwitch is active in state', async () => {
  let executed = 0;
  const loop = new ActionLoop({
    stepApproval: false,
    executor: async () => {
      executed++;
      return 'ok';
    }
  });

  const res = await loop.run(
    [{ action: 'click', target: '#btn' }],
    { state: { armed: true, armedUntil: Date.now() + 60000, killSwitch: true }, tabId: 1 }
  );

  assert.equal(res.status, 'ABORTED');
  assert.equal(res.executedSteps, 0);
  assert.equal(executed, 0);
});

test('ActionLoop aborts immediately when AbortController signal is aborted', async () => {
  const controller = new AbortController();
  controller.abort();

  const loop = new ActionLoop({ stepApproval: false });
  const res = await loop.run(
    [{ action: 'read_page' }],
    { state: armedState(), tabId: 1, signal: controller.signal }
  );

  assert.equal(res.status, 'ABORTED');
  assert.equal(res.executedSteps, 0);
});

test('isOperatorArmed returns false when armedUntil is 1ms in the past', () => {
  const now = 2000000;
  assert.equal(isOperatorArmed({ armed: true, armedUntil: now - 1, killSwitch: false }, now), false);
});

test('ActionLoop stops at maxSteps limit', async () => {
  const loop = new ActionLoop({
    maxSteps: 1,
    stepApproval: false,
    executor: async () => 'done'
  });

  const plan = [
    { action: 'read_page' },
    { action: 'read_page' },
    { action: 'read_page' }
  ];

  const res = await loop.run(plan, { state: armedState(), tabId: 1 });
  assert.equal(res.status, 'MAX_STEPS_REACHED');
  assert.equal(res.executedSteps, 1);
});

test('ActionLoop dry-run mode simulates dangerous actions without calling executor', async () => {
  let executorCalled = false;
  const loop = new ActionLoop({
    dryRun: true,
    stepApproval: false,
    executor: async () => {
      executorCalled = true;
      return 'should-not-run';
    }
  });

  const res = await loop.run(
    [{ action: 'navigate', target: 'https://example.com' }],
    { state: armedState(), tabId: 1 }
  );

  assert.equal(executorCalled, false);
  assert.equal(res.status, 'COMPLETED');
  assert.equal(res.executedSteps, 1);
  assert.equal(res.results[0].status, 'DRY_RUN');
  assert.equal(res.results[0].simulated, true);
});
