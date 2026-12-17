import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ALLOWED_OPERATOR_COMMANDS,
  isOperatorSender,
  isTabSender,
  validateOperatorMessage,
  isOperatorArmed
} from '../src/lib/security.js';

const EXT_ID = 'mockextensionid1234567890abcdef';
const PANEL_URL = `chrome-extension://${EXT_ID}/src/panel/panel.html`;

test('isOperatorSender fails closed for tabs, missing URLs, wrong IDs, and non-panel paths', () => {
  assert.equal(isOperatorSender({ id: EXT_ID, url: PANEL_URL }, EXT_ID), true);
  assert.equal(isOperatorSender({ id: EXT_ID }, EXT_ID), false);
  assert.equal(isOperatorSender({ id: EXT_ID, url: PANEL_URL, tab: { id: 1 } }, EXT_ID), false);
  assert.equal(isOperatorSender({ id: 'wrong-id', url: PANEL_URL }, EXT_ID), false);
  assert.equal(isOperatorSender({ id: EXT_ID, url: `chrome-extension://${EXT_ID}/src/other.html` }, EXT_ID), false);
  assert.equal(isOperatorSender(null, EXT_ID), false);
});

test('isTabSender validates content script senders', () => {
  assert.equal(isTabSender({ id: EXT_ID, tab: { id: 42 } }, EXT_ID), true);
  assert.equal(isTabSender({ id: EXT_ID }, EXT_ID), false);
  assert.equal(isTabSender({ id: 'wrong', tab: { id: 42 } }, EXT_ID), false);
});

test('ALLOWED_OPERATOR_COMMANDS includes Phase 3 agent commands', () => {
  assert.ok(ALLOWED_OPERATOR_COMMANDS.has('run_agent_plan'));
  assert.ok(ALLOWED_OPERATOR_COMMANDS.has('execute_action_loop'));
});

test('validateOperatorMessage handles ping, allowlist, prototype pollution, and tabId', () => {
  const ping = validateOperatorMessage({ type: 'ping' });
  assert.equal(ping.valid, true);
  assert.equal(ping.parsed.command, 'ping');

  const pingWithCommand = validateOperatorMessage({ type: 'ping', command: 'read_page' });
  assert.equal(pingWithCommand.valid, true);
  assert.equal(pingWithCommand.parsed.type, 'ping');
  assert.equal(pingWithCommand.parsed.command, 'ping');

  const disallowed = validateOperatorMessage({ command: 'eval_arbitrary' });
  assert.equal(disallowed.valid, false);

  const protoPayload = JSON.parse('{"command":"read_page","__proto__":{"polluted":true}}');
  const protoResult = validateOperatorMessage(protoPayload);
  assert.equal(protoResult.valid, false);

  const badTab = validateOperatorMessage({ command: 'read_page', tabId: -1 });
  assert.equal(badTab.valid, false);

  const valid = validateOperatorMessage({ command: 'run_agent_plan', tabId: 5 });
  assert.equal(valid.valid, true);
  assert.equal(valid.parsed.tabId, 5);
});

test('isOperatorArmed respects killSwitch and armedUntil timestamp', () => {
  const now = 1000000;
  assert.equal(isOperatorArmed({ armed: true, armedUntil: now + 5000, killSwitch: false }, now), true);
  assert.equal(isOperatorArmed({ armed: true, armedUntil: now + 5000, killSwitch: true }, now), false);
  assert.equal(isOperatorArmed({ armed: true, armedUntil: now - 1, killSwitch: false }, now), false);
  assert.equal(isOperatorArmed({ armed: false, armedUntil: now + 5000, killSwitch: false }, now), false);
});
