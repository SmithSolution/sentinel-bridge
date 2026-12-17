// Sentinel Operator Bridge - Audit Log Engine
// Capped at 1000 entries, auto-rotating, secret-redacted, local storage backed

import { sanitizeText } from './sanitize_content.js';

const MAX_AUDIT_ENTRIES = 1000;
const STORAGE_KEY = 'sentinel_audit_log';

/**
 * Redacts secrets from an object or string before committing to audit log
 * @param {any} val
 * @returns {any}
 */
export function sanitizeLogValue(val) {
  if (typeof val === 'string') {
    return sanitizeText(val).text;
  }
  if (val && typeof val === 'object') {
    try {
      const serialized = JSON.stringify(val);
      const sanitized = sanitizeText(serialized).text;
      return JSON.parse(sanitized);
    } catch {
      return '[COMPLEX_OBJECT_REDACTED]';
    }
  }
  return val;
}

/**
 * Appends an entry to the audit log, rotating when exceeding MAX_AUDIT_ENTRIES
 * @param {Object} entry - { command, source, decision, details, tabId, url }
 * @returns {Promise<Object>} The appended sanitized entry
 */
export async function appendAuditLog(entry) {
  const timestamp = Date.now();
  const sanitizedEntry = {
    id: `audit-${timestamp}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp,
    isoTime: new Date(timestamp).toISOString(),
    command: sanitizeLogValue(entry.command || 'unknown'),
    source: sanitizeLogValue(entry.source || 'operator'),
    decision: entry.decision || 'DENIED', // 'ALLOWED', 'DENIED', 'BLOCKED', 'ERROR', 'ARMED', 'DISARMED', 'KILL_SWITCH'
    details: sanitizeLogValue(entry.details || null),
    tabId: typeof entry.tabId === 'number' ? entry.tabId : null,
    url: entry.url ? sanitizeLogValue(entry.url) : null
  };

  try {
    if (typeof chrome !== 'undefined' && chrome.storage?.local) {
      const data = await chrome.storage.local.get([STORAGE_KEY]);
      const currentLog = Array.isArray(data[STORAGE_KEY]) ? data[STORAGE_KEY] : [];
      
      currentLog.push(sanitizedEntry);
      
      // Rotate if exceeding cap
      if (currentLog.length > MAX_AUDIT_ENTRIES) {
        currentLog.splice(0, currentLog.length - MAX_AUDIT_ENTRIES);
      }
      
      await chrome.storage.local.set({ [STORAGE_KEY]: currentLog });
    }
  } catch (err) {
    console.error('Failed to append to persistent audit log:', err);
  }

  return sanitizedEntry;
}

/**
 * Retrieves the full audit log
 * @returns {Promise<Array>}
 */
export async function getAuditLog() {
  try {
    if (typeof chrome !== 'undefined' && chrome.storage?.local) {
      const data = await chrome.storage.local.get([STORAGE_KEY]);
      return Array.isArray(data[STORAGE_KEY]) ? data[STORAGE_KEY] : [];
    }
  } catch (err) {
    console.error('Failed to retrieve audit log:', err);
  }
  return [];
}

/**
 * Clears the audit log
 * @returns {Promise<boolean>}
 */
export async function clearAuditLog() {
  try {
    if (typeof chrome !== 'undefined' && chrome.storage?.local) {
      await chrome.storage.local.set({ [STORAGE_KEY]: [] });
      return true;
    }
  } catch (err) {
    console.error('Failed to clear audit log:', err);
  }
  return false;
}
