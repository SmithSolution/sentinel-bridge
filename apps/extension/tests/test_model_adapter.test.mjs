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
});
