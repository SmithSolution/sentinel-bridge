// Unit tests for Audit Log & Secret Redaction

import { strict as assert } from 'node:assert';
import { test, describe } from 'node:test';

import { sanitizeLogValue } from '../src/lib/audit_log.js';

describe('audit_log.js - Audit Sanitization & Safety', () => {
  test('redacts plain text API keys and secrets in audit values', () => {
    const raw = 'Command failed with key: sk-abcdefghijklmnopqrstuvwxyz123456';
    const sanitized = sanitizeLogValue(raw);
    assert.ok(!sanitized.includes('sk-abcdef'));
    assert.ok(sanitized.includes('[REDACTED]'));
  });

  test('redacts secrets in structured objects recursively', () => {
    const obj = {
      user: 'operator',
      token: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
      nested: {
        card: '4111 1111 1111 1111',
        ssn: '123-45-6789'
      }
    };
    const sanitized = sanitizeLogValue(obj);
    assert.equal(sanitized.user, 'operator');
    assert.ok(!sanitized.token.includes('eyJhbGciOiJIUzI1NiI'));
    assert.ok(sanitized.token.includes('[REDACTED_TOKEN]'));
    assert.ok(sanitized.nested.card.includes('[REDACTED_CARD]'));
    assert.ok(sanitized.nested.ssn.includes('[REDACTED_SSN]'));
  });

  test('preserves safe metadata without alteration', () => {
    const safeData = { command: 'read_page', tabId: 10, url: 'http://localhost:3000/test' };
    const sanitized = sanitizeLogValue(safeData);
    assert.deepEqual(sanitized, safeData);
  });
});
