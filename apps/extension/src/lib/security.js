// Sentinel Operator Bridge - Security & Validation Layer
// Enforces strict sender verification, message schema validation, and fail-closed operator gates

export const ALLOWED_OPERATOR_COMMANDS = new Set([
  'ping',
  'read_page',
  'set_directive',
  'start_capture',
  'stop_capture',
  'get_capture',
  'screenshot',
  'sanitize_content',
  'sanitize_network',
  'arm_operator',
  'disarm_operator',
  'get_operator_state',
  'kill_switch',
  'get_audit_log',
  'clear_audit_log',
  'export_audit_log',
  'run_agent_plan',
  'execute_action_loop'
]);

// Action primitives that require armed operator state AND explicit user confirmation
export const DANGEROUS_ACTION_COMMANDS = new Set([
  'navigate',
  'click',
  'type',
  'download',
  'form_submit',
  'cross_origin'
]);

/**
 * Validates that a message originates strictly from the trusted extension operator panel.
 * Fails closed: rejects missing senders, incorrect extension IDs, any tab context, and non-panel URLs.
 * 
 * @param {Object} sender - chrome.runtime MessageSender
 * @param {string} [expectedId] - Optional extension ID override for testing
 * @returns {boolean} True if and only if sender is the extension side panel
 */
export function isOperatorSender(sender, expectedId = null) {
  if (!sender || typeof sender !== 'object') {
    return false;
  }

  const extensionId = expectedId || (typeof chrome !== 'undefined' && chrome?.runtime?.id) || null;
  if (!extensionId || sender.id !== extensionId) {
    return false;
  }

  // Any message arriving with a tab property originates from or passes through a tab context: UNTRUSTED
  if (sender.tab) {
    return false;
  }

  if (!sender.url || typeof sender.url !== 'string') {
    return false;
  }

  try {
    const parsed = new URL(sender.url);
    if (parsed.protocol !== 'chrome-extension:') {
      return false;
    }
    if (parsed.host !== extensionId) {
      return false;
    }
    // Must strictly match the canonical side panel path
    return parsed.pathname === '/src/panel/panel.html';
  } catch {
    return false;
  }
}

/**
 * Validates that a message originates from a content script running in an extension tab.
 * 
 * @param {Object} sender - chrome.runtime MessageSender
 * @param {string} [expectedId] - Optional extension ID override for testing
 * @returns {boolean}
 */
export function isTabSender(sender, expectedId = null) {
  if (!sender || typeof sender !== 'object') {
    return false;
  }

  const extensionId = expectedId || (typeof chrome !== 'undefined' && chrome?.runtime?.id) || null;
  if (!extensionId || sender.id !== extensionId) {
    return false;
  }

  return Boolean(sender.tab && typeof sender.tab.id === 'number');
}

/**
 * Validates message structure against expected schema.
 * Rejects prototype-polluting payloads, non-objects, and unlisted commands.
 * 
 * @param {any} message - Message payload to validate
 * @returns {{ valid: boolean, error?: string, parsed?: Object }}
 */
export function validateOperatorMessage(message) {
  if (!message || typeof message !== 'object' || Array.isArray(message)) {
    return { valid: false, error: 'Message must be a non-null object' };
  }

  // Guard against prototype pollution on own properties
  const prohibited = ['__proto__', 'constructor', 'prototype'];
  for (const key of prohibited) {
    if (Object.prototype.hasOwnProperty.call(message, key)) {
      return { valid: false, error: `Prohibited object key '${key}' detected` };
    }
  }

  // Handle ping
  if (message.type === 'ping') {
    return { valid: true, parsed: { type: 'ping', command: 'ping' } };
  }

  const { command, data, tabId } = message;

  if (typeof command !== 'string' || !command.trim()) {
    return { valid: false, error: 'Message missing valid command string' };
  }

  const normalizedCommand = command.trim();
  if (!ALLOWED_OPERATOR_COMMANDS.has(normalizedCommand)) {
    return { valid: false, error: `Command '${normalizedCommand}' is not in operator allowlist` };
  }

  if (tabId !== undefined && (typeof tabId !== 'number' || !Number.isInteger(tabId) || tabId < 0)) {
    return { valid: false, error: 'tabId must be a positive integer if provided' };
  }

  return {
    valid: true,
    parsed: {
      type: message.type || 'command',
      command: normalizedCommand,
      data: data !== undefined ? data : null,
      tabId: tabId || null,
      confirmation: Boolean(message.confirmation)
    }
  };
}

/**
 * Computes whether the armed state has expired.
 * No reliance on setTimeout; evaluates timestamp directly on each check.
 * 
 * @param {{ armed: boolean, armedUntil: number, killSwitch: boolean }} state
 * @param {number} [now]
 * @returns {boolean}
 */
export function isOperatorArmed(state, now = Date.now()) {
  if (!state || typeof state !== 'object') return false;
  if (state.killSwitch) return false;
  if (!state.armed) return false;
  if (typeof state.armedUntil !== 'number' || now >= state.armedUntil) {
    return false;
  }
  return true;
}
