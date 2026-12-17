// Sentinel Operator Bridge - Network Guard
// safeFetch() allowlist wrapper enforcing outbound destination boundaries

import { appendAuditLog } from './audit_log.js';

export const DEFAULT_ALLOWED_HOSTS = new Set([
  'localhost',
  '127.0.0.1',
  '::1'
]);

const STORAGE_ALLOWLIST_KEY = 'sentinel_network_allowlist';

/**
 * Retrieves the current host allowlist from storage
 * @returns {Promise<Set<string>>}
 */
export async function getNetworkAllowlist() {
  const allowlist = new Set(DEFAULT_ALLOWED_HOSTS);
  try {
    if (typeof chrome !== 'undefined' && chrome.storage?.local) {
      const data = await chrome.storage.local.get([STORAGE_ALLOWLIST_KEY]);
      if (Array.isArray(data[STORAGE_ALLOWLIST_KEY])) {
        for (const host of data[STORAGE_ALLOWLIST_KEY]) {
          if (typeof host === 'string') {
            allowlist.add(host.trim().toLowerCase());
          }
        }
      }
    }
  } catch (err) {
    console.error('Failed to read network allowlist:', err);
  }
  return allowlist;
}

/**
 * Checks if a URL is permitted by the allowlist
 * @param {string|URL} url
 * @param {Set<string>} [customAllowlist]
 * @returns {Promise<{ allowed: boolean, hostname: string, error?: string }>}
 */
export async function isUrlAllowed(url, customAllowlist = null) {
  try {
    const parsed = new URL(url);
    const hostname = parsed.hostname.toLowerCase();
    const allowlist = customAllowlist || await getNetworkAllowlist();

    if (allowlist.has(hostname)) {
      return { allowed: true, hostname };
    }

    return {
      allowed: false,
      hostname,
      error: `Outbound request to host '${hostname}' is not in the operator allowlist`
    };
  } catch (err) {
    return {
      allowed: false,
      hostname: 'unknown',
      error: `Invalid URL format: ${err.message}`
    };
  }
}

/**
 * Hardened fetch wrapper restricting outbound requests strictly to allowlisted domains
 * @param {string|URL} url
 * @param {RequestInit} [options]
 * @returns {Promise<Response>}
 */
export async function safeFetch(url, options = {}) {
  const check = await isUrlAllowed(url);

  if (!check.allowed) {
    await appendAuditLog({
      command: 'safeFetch',
      source: 'network_guard',
      decision: 'BLOCKED',
      details: check.error,
      url: String(url)
    });
    throw new Error(check.error);
  }

  await appendAuditLog({
    command: 'safeFetch',
    source: 'network_guard',
    decision: 'ALLOWED',
    details: `Outbound fetch authorized to ${check.hostname}`,
    url: String(url)
  });

  return fetch(url, options);
}
