// Sentinel Operator Bridge - Service Worker (MV3)
// Enforcement point for operator-only command gate, persistent lifecycle, and safety controls

import { sanitizeContent, sanitizeText, wrapUntrustedPageData } from '../lib/sanitize_content.js';
import { sanitizeNetwork } from '../lib/sanitize_network.js';
import {
  isOperatorSender,
  isTabSender,
  validateOperatorMessage,
  isOperatorArmed,
  DANGEROUS_ACTION_COMMANDS
} from '../lib/security.js';
import { appendAuditLog, getAuditLog, clearAuditLog } from '../lib/audit_log.js';
import { ModelAdapter } from '../lib/model_adapter.js';
import { ActionLoop } from '../lib/action_loop.js';

/**
 * Ephemeral session state keys (storage.session)
 * Persisted across service worker idle sleep cycles
 */
const SESSION_STORAGE_KEY = 'sentinel_session_state';
const LOCAL_STORAGE_KEY = 'sentinel_local_state';

// Default in-memory state fallback
let state = {
  armed: false,
  armedUntil: 0,
  killSwitch: false,
  captureActive: false,
  capturedContent: [],
  directives: [],
  currentTab: null
};

// In-flight abort controller
let activeController = new AbortController();

/**
 * Hydrates state from chrome.storage.session and chrome.storage.local
 */
async function hydrateState() {
  try {
    if (typeof chrome !== 'undefined') {
      if (chrome.storage?.session) {
        const sessionData = await chrome.storage.session.get([SESSION_STORAGE_KEY]);
        if (sessionData[SESSION_STORAGE_KEY]) {
          state.armed = Boolean(sessionData[SESSION_STORAGE_KEY].armed);
          state.armedUntil = Number(sessionData[SESSION_STORAGE_KEY].armedUntil) || 0;
          state.killSwitch = Boolean(sessionData[SESSION_STORAGE_KEY].killSwitch);
        }
      }

      if (chrome.storage?.local) {
        const localData = await chrome.storage.local.get([LOCAL_STORAGE_KEY]);
        if (localData[LOCAL_STORAGE_KEY]) {
          state.directives = Array.isArray(localData[LOCAL_STORAGE_KEY].directives)
            ? localData[LOCAL_STORAGE_KEY].directives
            : [];
          state.capturedContent = Array.isArray(localData[LOCAL_STORAGE_KEY].capturedContent)
            ? localData[LOCAL_STORAGE_KEY].capturedContent
            : [];
          state.captureActive = Boolean(localData[LOCAL_STORAGE_KEY].captureActive);
          state.currentTab = localData[LOCAL_STORAGE_KEY].currentTab || null;
        }
      }
    }
  } catch (err) {
    console.error('State hydration failed:', err);
  }
}

/**
 * Persists session state to storage.session
 */
async function persistSessionState() {
  try {
    if (typeof chrome !== 'undefined' && chrome.storage?.session) {
      await chrome.storage.session.set({
        [SESSION_STORAGE_KEY]: {
          armed: state.armed,
          armedUntil: state.armedUntil,
          killSwitch: state.killSwitch
        }
      });
    }
  } catch (err) {
    console.error('Failed to persist session state:', err);
  }
}

/**
 * Persists persistent state to storage.local
 */
async function persistLocalState() {
  try {
    if (typeof chrome !== 'undefined' && chrome.storage?.local) {
      await chrome.storage.local.set({
        [LOCAL_STORAGE_KEY]: {
          directives: state.directives,
          capturedContent: state.capturedContent,
          captureActive: state.captureActive,
          currentTab: state.currentTab
        }
      });
    }
  } catch (err) {
    console.error('Failed to persist local state:', err);
  }
}

/**
 * Configures side panel behavior on install
 */
if (typeof chrome !== 'undefined' && chrome.runtime?.onInstalled) {
  chrome.runtime.onInstalled.addListener(() => {
    if (chrome.sidePanel?.setPanelBehavior) {
      chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
    }
  });
}

/**
 * Resolves and verifies target tab ID using activeTab / lastFocusedWindow
 * @param {number|null} [requestedTabId]
 * @returns {Promise<chrome.tabs.Tab|null>}
 */
async function resolveTargetTab(requestedTabId = null) {
  if (typeof requestedTabId === 'number') {
    try {
      const tab = await chrome.tabs.get(requestedTabId);
      if (tab && tab.id) return tab;
    } catch {
      // Fall through to query if requested tab is closed or invalid
    }
  }

  try {
    const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    return tab || null;
  } catch (err) {
    console.error('Failed to resolve active tab:', err);
    return null;
  }
}

/**
 * Handles incoming data-only messages from tabs (content scripts)
 */
async function handleTabMessage(message, sender, sendResponse) {
  await hydrateState();

  if (state.killSwitch) {
    sendResponse({ error: 'Kill switch active: All actions halted' });
    return;
  }

  if (message.type === 'page_content') {
    const sanitized = sanitizeContent(message.data);

    if (state.captureActive && state.currentTab === sender.tab.id) {
      state.capturedContent.push({
        tabId: sender.tab.id,
        url: sender.tab.url,
        timestamp: Date.now(),
        ...sanitized
      });
      await persistLocalState();
    }

    sendResponse({
      type: 'sanitized_content',
      data: sanitized,
      fromTab: true
    });
    return;
  }

  if (message.type === 'network_request') {
    const sanitized = sanitizeNetwork(message.data);
    sendResponse({
      type: 'sanitized_network',
      data: sanitized,
      fromTab: true
    });
    return;
  }

  if (message.type === 'dom_mutation') {
    await appendAuditLog({
      command: 'dom_mutation_alert',
      source: 'content_script',
      decision: 'LOGGED',
      details: `Observed ${message.count} mutations`,
      tabId: sender.tab.id,
      url: message.url
    });
    sendResponse({ received: true });
    return;
  }

  // Reject any attempt by a tab to execute commands
  sendResponse({ error: 'Messages from tabs are strictly data-only' });
}

/**
 * Handles operator commands strictly from the verified panel
 */
async function handleOperatorMessage(message, sender, sendResponse) {
  await hydrateState();

  const validation = validateOperatorMessage(message);
  if (!validation.valid) {
    await appendAuditLog({
      command: 'validation_failure',
      source: 'operator_panel',
      decision: 'DENIED',
      details: validation.error
    });
    sendResponse({ error: validation.error });
    return;
  }

  const { command, data, tabId, confirmation } = validation.parsed;

  // Immediate kill switch handler (can execute even when kill switch is on)
  if (command === 'kill_switch') {
    state.killSwitch = true;
    state.armed = false;
    state.armedUntil = 0;
    activeController.abort();
    activeController = new AbortController();
    await persistSessionState();
    await appendAuditLog({
      command: 'kill_switch',
      source: 'operator_panel',
      decision: 'KILL_SWITCH',
      details: 'Emergency kill switch triggered. All operations halted.'
    });
    sendResponse({ success: true, killSwitch: true, message: 'Kill switch engaged. Operations halted.' });
    return;
  }

  // Check if kill switch is active for all other commands
  if (state.killSwitch) {
    if (command === 'arm_operator' || command === 'disarm_operator') {
      // Disarm resets kill switch
      if (command === 'disarm_operator') {
        state.killSwitch = false;
        state.armed = false;
        state.armedUntil = 0;
        await persistSessionState();
        sendResponse({ success: true, armed: false, killSwitch: false });
        return;
      }
    }
    sendResponse({ error: 'Kill switch is engaged. Disarm or reset to resume operations.' });
    return;
  }

  // Fast ping response
  if (command === 'ping') {
    const armed = isOperatorArmed(state);
    sendResponse({
      type: 'pong',
      status: 'active',
      armed,
      armedUntil: state.armedUntil,
      killSwitch: state.killSwitch,
      timestamp: Date.now()
    });
    return;
  }

  // Arm operator command
  if (command === 'arm_operator') {
    const durationMs = (typeof data?.durationMs === 'number' && data.durationMs > 0)
      ? data.durationMs
      : 5 * 60 * 1000; // Default 5 minutes auto-timeout
    
    state.armed = true;
    state.armedUntil = Date.now() + durationMs;
    state.killSwitch = false;
    await persistSessionState();

    await appendAuditLog({
      command: 'arm_operator',
      source: 'operator_panel',
      decision: 'ARMED',
      details: `Operator armed for ${Math.round(durationMs / 1000)} seconds`
    });

    sendResponse({
      success: true,
      armed: true,
      armedUntil: state.armedUntil,
      remainingSeconds: Math.round(durationMs / 1000)
    });
    return;
  }

  // Disarm operator command
  if (command === 'disarm_operator') {
    state.armed = false;
    state.armedUntil = 0;
    await persistSessionState();

    await appendAuditLog({
      command: 'disarm_operator',
      source: 'operator_panel',
      decision: 'DISARMED',
      details: 'Operator voluntarily disarmed'
    });

    sendResponse({ success: true, armed: false, armedUntil: 0 });
    return;
  }

  // Operator state query
  if (command === 'get_operator_state') {
    const armed = isOperatorArmed(state);
    sendResponse({
      armed,
      armedUntil: state.armedUntil,
      killSwitch: state.killSwitch,
      captureActive: state.captureActive,
      capturedCount: state.capturedContent.length,
      directives: state.directives
    });
    return;
  }

  // Audit log commands
  if (command === 'get_audit_log') {
    const log = await getAuditLog();
    sendResponse({ success: true, log });
    return;
  }

  if (command === 'clear_audit_log') {
    await clearAuditLog();
    sendResponse({ success: true });
    return;
  }

  // Check dangerous action commands
  if (DANGEROUS_ACTION_COMMANDS.has(command)) {
    const armed = isOperatorArmed(state);
    if (!armed) {
      await appendAuditLog({
        command,
        source: 'operator_panel',
        decision: 'DENIED',
        details: 'Attempted dangerous action while operator is disarmed or expired'
      });
      sendResponse({
        error: 'Action blocked: Operator is disarmed or armed session has expired',
        requiresArm: true
      });
      return;
    }

    if (!confirmation) {
      await appendAuditLog({
        command,
        source: 'operator_panel',
        decision: 'DENIED',
        details: 'Attempted dangerous action without explicit operator confirmation'
      });
      sendResponse({
        error: 'Dangerous action requires explicit user confirmation',
        requiresConfirmation: true,
        action: command,
        target: data
      });
      return;
    }
  }

  // Execute standard operator commands
  await executeCommand(command, data, tabId, sendResponse, confirmation);
}

/**
 * Executes allowlisted operator command
 */
async function executeCommand(command, data, requestedTabId, sendResponse, confirmation = false) {
  try {
    switch (command) {
      case 'read_page': {
        const tab = await resolveTargetTab(requestedTabId);
        if (!tab || !tab.id) {
          sendResponse({ error: 'No active tab accessible' });
          return;
        }

        state.currentTab = tab.id;
        await persistLocalState();

        // Inject content extraction script on demand via chrome.scripting + activeTab
        const results = await chrome.scripting.executeScript({
          target: { tabId: tab.id },
          func: () => document.documentElement.outerHTML
        });

        if (results && results[0] && results[0].result) {
          const sanitized = sanitizeContent(results[0].result);
          const delimitedText = wrapUntrustedPageData(sanitized.text);

          await appendAuditLog({
            command: 'read_page',
            source: 'operator_panel',
            decision: 'ALLOWED',
            details: `Read page with verdict ${sanitized.verdict}`,
            tabId: tab.id,
            url: tab.url
          });

          sendResponse({
            data: {
              ...sanitized,
              delimitedText,
              url: tab.url,
              title: tab.title
            }
          });
        } else {
          sendResponse({ error: 'Failed to extract DOM content from tab' });
        }
        break;
      }

      case 'set_directive': {
        if (typeof data === 'string') {
          const sanitized = sanitizeText(data);
          if (sanitized.verdict === 'SAFE') {
            state.directives.push({
              text: sanitized.text,
              timestamp: Date.now()
            });
            await persistLocalState();

            await appendAuditLog({
              command: 'set_directive',
              source: 'operator_panel',
              decision: 'ALLOWED',
              details: `Set directive: ${sanitized.text}`
            });

            sendResponse({ success: true, directives: state.directives });
          } else {
            await appendAuditLog({
              command: 'set_directive',
              source: 'operator_panel',
              decision: 'BLOCKED',
              details: 'Directive contained unsafe injection findings'
            });
            sendResponse({ error: 'Directive contains unsafe content', findings: sanitized.findings });
          }
        } else {
          sendResponse({ error: 'Directive must be a string' });
        }
        break;
      }

      case 'start_capture': {
        state.captureActive = true;
        state.capturedContent = [];
        await persistLocalState();
        await appendAuditLog({
          command: 'start_capture',
          source: 'operator_panel',
          decision: 'ALLOWED',
          details: 'Capture session started'
        });
        sendResponse({ success: true, message: 'Capture started' });
        break;
      }

      case 'stop_capture': {
        state.captureActive = false;
        await persistLocalState();
        await appendAuditLog({
          command: 'stop_capture',
          source: 'operator_panel',
          decision: 'ALLOWED',
          details: `Capture stopped with ${state.capturedContent.length} items`
        });
        sendResponse({
          success: true,
          message: 'Capture stopped',
          capturedCount: state.capturedContent.length
        });
        break;
      }

      case 'get_capture': {
        sendResponse({
          success: true,
          content: state.capturedContent,
          active: state.captureActive
        });
        break;
      }

      case 'screenshot': {
        const tab = await resolveTargetTab(requestedTabId);
        if (!tab || !tab.id) {
          sendResponse({ error: 'No active tab available for screenshot' });
          return;
        }

        const screenshot = await chrome.tabs.captureVisibleTab(tab.windowId || null, {
          format: 'png',
          quality: 80
        });

        await appendAuditLog({
          command: 'screenshot',
          source: 'operator_panel',
          decision: 'ALLOWED',
          details: 'Captured tab screenshot',
          tabId: tab.id,
          url: tab.url
        });

        sendResponse({ success: true, screenshot });
        break;
      }

      case 'sanitize_content': {
        const sanitized = sanitizeContent(typeof data === 'string' ? data : '');
        sendResponse({ data: sanitized });
        break;
      }

      case 'sanitize_network': {
        const sanitized = sanitizeNetwork(data || {});
        sendResponse({ data: sanitized });
        break;
      }

      case 'run_agent_plan': {
        const settingsData = await chrome.storage.local.get(['sentinel_settings']);
        const settings = settingsData.sentinel_settings || {};
        const adapter = new ModelAdapter({
          endpoint: settings.endpoint || 'http://localhost:11434',
          model: settings.model || 'mistral'
        });
        const prompt = typeof data?.prompt === 'string' ? data.prompt : '';
        const pageContent = typeof data?.pageContent === 'string' ? data.pageContent : '';
        const planResult = await adapter.plan({
          prompt,
          pageContent,
          directives: state.directives,
          signal: activeController.signal
        });
        sendResponse({ success: true, ...planResult });
        break;
      }

      case 'execute_action_loop': {
        const settingsData = await chrome.storage.local.get(['sentinel_settings']);
        const settings = settingsData.sentinel_settings || {};
        const plan = Array.isArray(data?.plan) ? data.plan : [];
        const dryRun = Boolean(data?.dryRun !== undefined ? data.dryRun : settings.dryRun);
        const stepApproval = Boolean(data?.stepApproval !== undefined ? data.stepApproval : settings.stepApproval);
        const maxSteps = Number(data?.maxSteps || settings.maxSteps || 10);
        const maxDurationMs = Number(data?.maxDurationMs || settings.maxDurationMs || 60000);

        const loop = new ActionLoop({
          maxSteps,
          maxDurationMs,
          dryRun,
          stepApproval,
          explicitConfirmation: Boolean(confirmation),
          executor: async (action, target, tabId) => {
            return new Promise((resolve, reject) => {
              executeCommand(action, target, tabId, (res) => {
                if (res?.error) reject(new Error(res.error));
                else resolve(res);
              }, Boolean(confirmation));
            });
          }
        });

        const loopResult = await loop.run(plan, {
          state,
          tabId: requestedTabId,
          signal: activeController.signal,
          confirmation: Boolean(confirmation)
        });

        sendResponse({ success: true, ...loopResult });
        break;
      }

      default:
        sendResponse({ error: `Unknown command: ${command}` });
    }
  } catch (error) {
    console.error('Command execution error:', error);
    await appendAuditLog({
      command,
      source: 'operator_panel',
      decision: 'ERROR',
      details: error.message
    });
    sendResponse({ error: error.message });
  }
}

/**
 * Primary message listener: Strict sender verification & fail closed
 */
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Check if sender is from a tab (content script)
  if (isTabSender(sender)) {
    handleTabMessage(message, sender, sendResponse);
    return true; // Keep channel open for async response
  }

  // Check if sender is strictly from extension operator panel
  if (isOperatorSender(sender)) {
    handleOperatorMessage(message, sender, sendResponse);
    return true; // Keep channel open for async response
  }

  // FAIL CLOSED: reject all other senders (no || !sender.tab fallback!)
  console.warn('Rejected unauthorized message sender:', sender);
  sendResponse({ error: 'Unauthorized sender: Access denied' });
  return false;
});

// Initialize and hydrate state immediately on service worker wake
hydrateState().then(() => {
  console.log('Sentinel Operator Bridge service worker hydrated and active');
});
