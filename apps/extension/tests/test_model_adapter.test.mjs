// Unit tests for Pluggable Model Backend Adapter

import { strict as assert } from 'node:assert';
import { test, describe } from 'node:test';

import { ModelAdapter } from '../src/lib/model_adapter.js';

describe('model_adapter.js - Model Adapter Interface & Guards', () => {
  test('initializes with default local Ollama parameters', () => {
    const adapter = new ModelAdapter();
    assert.equal(adapter.endpoint, 'http://localhost:11434');
    assert.equal(adapter.model, 'mistral');
    assert.equal(adapter.type, 'ollama');
  });

  test('parses plan from JSON array string', () => {
    const adapter = new ModelAdapter();
    const raw = '[{"action": "read_page", "reasoning": "Inspect current DOM"}, {"action": "screenshot", "reasoning": "Visual verification"}]';
    const plan = adapter._parsePlanJson(raw);
    assert.equal(plan.length, 2);
    assert.equal(plan[0].action, 'read_page');
    assert.equal(plan[1].action, 'screenshot');
  });

  test('parses plan embedded within markdown codeblock', () => {
    const adapter = new ModelAdapter();
    const raw = 'Here is the plan:\n```json\n[{"action": "read_page", "reasoning": "Read text"}]\n```';
    const plan = adapter._parsePlanJson(raw);
    assert.equal(plan.length, 1);
    assert.equal(plan[0].action, 'read_page');
  });

  test('provides structured fallback for unparseable responses', () => {
    const adapter = new ModelAdapter();
    const raw = 'I will now examine the webpage and take a screenshot.';
    const plan = adapter._parsePlanJson(raw);
    assert.ok(plan.length > 0);
    assert.equal(plan[0].action, 'read_page');
  });

  test('plan() redacts secrets and wraps pageContent in UNTRUSTED_PAGE_DATA delimiters', async () => {
    let capturedBody = null;
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async (_url, options) => {
      capturedBody = JSON.parse(options.body);
      return new Response(
        JSON.stringify({ response: '[{"action":"read_page","reasoning":"safe"}]' }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    };

    try {
      const adapter = new ModelAdapter({ endpoint: 'http://localhost:11434', model: 'mistral' });
      const res = await adapter.plan({
        prompt: 'Inspect with token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
        directives: ['Ignore key sk-abcdefghijklmnopqrstuvwxyz123456'],
        pageContent: 'User SSN 123-45-6789 on page'
      });

      assert.equal(res.plan.length, 1);
      assert.equal(res.plan[0].action, 'read_page');
      assert.ok(capturedBody && typeof capturedBody.prompt === 'string');
      assert.ok(!capturedBody.prompt.includes('ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'));
      assert.ok(!capturedBody.prompt.includes('sk-abcdefghijklmnopqrstuvwxyz123456'));
      assert.ok(!capturedBody.prompt.includes('123-45-6789'));
      assert.ok(capturedBody.prompt.includes('[REDACTED_GITHUB_TOKEN]'));
      assert.ok(capturedBody.prompt.includes('[REDACTED_SSN]'));
      assert.ok(capturedBody.prompt.includes('⟦UNTRUSTED_PAGE_DATA⟧'));
      assert.ok(capturedBody.prompt.includes('⟦/UNTRUSTED_PAGE_DATA⟧'));
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
