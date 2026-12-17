// Unit tests for Security & Operator Gate Layer

import { strict as assert } from 'node:assert';
import { test, describe } from 'node:test';

import {
  isOperatorSender,
  isTabSender,
  validateOperatorMessage,
  isOperatorArmed,
  ALLOWED_OPERATOR_COMMANDS
} from '../src/lib/security.js';

const EXTENSION_ID = 'test-extension-id-12345';

describe('security.js - Operator Gate Validation', () => {
  describe('isOperatorSender()', () => {
    test('accepts valid operator sender from exact panel URL', () => {
      const sender = {
        id: EXTENSION_ID,
        url: `chrome-extension://${EXTENSION_ID}/src/panel/panel.html`
      };
      assert.equal(isOperatorSender(sender, EXTENSION_ID), true);
    });

    test('accepts valid operator sender with query parameters', () => {
      const sender = {
        id: EXTENSION_ID,
        url: `chrome-extension://${EXTENSION_ID}/src/panel/panel.html?tabId=42`
      };
      assert.equal(isOperatorSender(sender, EXTENSION_ID), true);
    });

    test('rejects sender with wrong extension ID', () => {
      const sender = {
        id: 'attacker-extension-id',
        url: `chrome-extension://${EXTENSION_ID}/src/panel/panel.html`
      };
      assert.equal(isOperatorSender(sender, EXTENSION_ID), false);
    });

    test('rejects sender originating from a tab (even if URL looks like panel)', () => {
      const sender = {
        id: EXTENSION_ID,
        tab: { id: 101, url: 'https://example.com' },
        url: `chrome-extension://${EXTENSION_ID}/src/panel/panel.html`
      };
      assert.equal(isOperatorSender(sender, EXTENSION_ID), false);
    });

    test('rejects sender with incorrect panel path (e.g. legacy sidepanel.html)', () => {
      const sender = {
        id: EXTENSION_ID,
        url: `chrome-extension://${EXTENSION_ID}/src/panel/sidepanel.html`
      };
      assert.equal(isOperatorSender(sender, EXTENSION_ID), false);
    });

    test('rejects sender with external origin (e.g. evil.com)', () => {
      const sender = {
        id: EXTENSION_ID,
        url: 'https://evil.com/src/panel/panel.html'
      };
      assert.equal(isOperatorSender(sender, EXTENSION_ID), false);
    });

    test('rejects null or non-object sender (fail closed)', () => {
      assert.equal(isOperatorSender(null, EXTENSION_ID), false);
      assert.equal(isOperatorSender(undefined, EXTENSION_ID), false);
      assert.equal(isOperatorSender('sender', EXTENSION_ID), false);
    });
  });

  describe('isTabSender()', () => {
    test('accepts sender with valid tab context and matching extension ID', () => {
      const sender = {
        id: EXTENSION_ID,
        tab: { id: 7, url: 'https://target-page.test' }
      };
      assert.equal(isTabSender(sender, EXTENSION_ID), true);
    });

    test('rejects sender missing tab context', () => {
      const sender = { id: EXTENSION_ID };
      assert.equal(isTabSender(sender, EXTENSION_ID), false);
    });

    test('rejects sender with mismatched extension ID', () => {
      const sender = {
        id: 'spoofed-id',
        tab: { id: 7 }
      };
      assert.equal(isTabSender(sender, EXTENSION_ID), false);
    });
  });

  describe('validateOperatorMessage()', () => {
    test('validates ping message', () => {
      const result = validateOperatorMessage({ type: 'ping' });
      assert.equal(result.valid, true);
      assert.equal(result.parsed.command, 'ping');
    });

    test('validates allowed operator commands', () => {
      for (const cmd of ALLOWED_OPERATOR_COMMANDS) {
        const result = validateOperatorMessage({ command: cmd, data: 'test-data', tabId: 12 });
        assert.equal(result.valid, true, `Expected command '${cmd}' to be valid`);
        assert.equal(result.parsed.command, cmd);
      }
    });

    test('rejects unlisted command', () => {
      const result = validateOperatorMessage({ command: 'malicious_eval' });
      assert.equal(result.valid, false);
      assert.ok(result.error.includes('not in operator allowlist'));
    });

    test('rejects null or non-object payload', () => {
      assert.equal(validateOperatorMessage(null).valid, false);
      assert.equal(validateOperatorMessage('read_page').valid, false);
      assert.equal(validateOperatorMessage([]).valid, false);
    });

    test('rejects prototype pollution attempts', () => {
      const polluted = JSON.parse('{"__proto__": {"admin": true}, "command": "read_page"}');
      assert.equal(validateOperatorMessage(polluted).valid, false);
    });

    test('rejects invalid tabId values', () => {
      assert.equal(validateOperatorMessage({ command: 'read_page', tabId: -5 }).valid, false);
      assert.equal(validateOperatorMessage({ command: 'read_page', tabId: 'not-a-number' }).valid, false);
    });
  });

  describe('isOperatorArmed() & Expiry', () => {
    const now = 1000000;

    test('returns true when armed and timestamp has not expired', () => {
      const state = { armed: true, armedUntil: now + 60000, killSwitch: false };
      assert.equal(isOperatorArmed(state, now), true);
    });

    test('returns false when armedUntil is in the past (auto-disarmed)', () => {
      const state = { armed: true, armedUntil: now - 1, killSwitch: false };
      assert.equal(isOperatorArmed(state, now), false);
    });

    test('returns false when exactly at armedUntil boundary', () => {
      const state = { armed: true, armedUntil: now, killSwitch: false };
      assert.equal(isOperatorArmed(state, now), false);
    });

    test('returns false when kill switch is active regardless of armedUntil', () => {
      const state = { armed: true, armedUntil: now + 60000, killSwitch: true };
      assert.equal(isOperatorArmed(state, now), false);
    });

    test('returns false when armed flag is false', () => {
      const state = { armed: false, armedUntil: now + 60000, killSwitch: false };
      assert.equal(isOperatorArmed(state, now), false);
    });
  });
});
