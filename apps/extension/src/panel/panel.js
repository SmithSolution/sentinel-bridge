// Sentinel Operator Bridge - Operator Panel (MV3)
// Fully accessible, themeable, tabbed operator interface with strict paste fencing

import DOMPurify from '../lib/dompurify.js';
import { sanitizeText } from '../lib/sanitize_content.js';

// DOM Element Registry
const elements = {
  // Header
  statusPill: document.getElementById('status-pill'),
  statusText: document.getElementById('status-text'),
  themeToggle: document.getElementById('theme-toggle'),
  btnKill: document.getElementById('btn-kill'),

  // Tabs
  tabButtons: document.querySelectorAll('.tab-btn'),
  tabPanels: document.querySelectorAll('.tab-panel'),

  // Command Tab
  armBar: document.querySelector('.arm-bar'),
  armLabel: document.getElementById('arm-label'),
  armCountdown: document.getElementById('arm-countdown'),
  btnToggleArm: document.getElementById('btn-toggle-arm'),
  commandSelect: document.getElementById('command-select'),
  dataInputRow: document.getElementById('data-input-row'),
  commandData: document.getElementById('command-data'),
  btnPaste: document.getElementById('btn-paste'),
  btnExecute: document.getElementById('btn-execute'),
  resultStream: document.getElementById('result-stream'),
  streamEmpty: document.getElementById('stream-empty'),

  // Page Scan Tab
  btnScanNow: document.getElementById('btn-scan-now'),
  metricVerdict: document.getElementById('metric-verdict'),
  metricHidden: document.getElementById('metric-hidden'),
  metricInjections: document.getElementById('metric-injections'),
  metricSecrets: document.getElementById('metric-secrets'),
  scanDiffOutput: document.getElementById('scan-diff-output'),
  btnCopySanitized: document.getElementById('btn-copy-sanitized'),

  // Permissions Tab
  currentSiteDomain: document.getElementById('current-site-domain'),
  toggleRead: document.getElementById('toggle-read'),
  toggleAct: document.getElementById('toggle-act'),
  toggleNetwork: document.getElementById('toggle-network'),
  allowlistTags: document.getElementById('allowlist-tags'),

  // Audit Tab
  auditFilterSelect: document.getElementById('audit-filter-select'),
  btnExportAudit: document.getElementById('btn-export-audit'),
  btnClearAudit: document.getElementById('btn-clear-audit'),
  auditTbody: document.getElementById('audit-tbody'),

  // Settings Tab
  settingEndpoint: document.getElementById('setting-endpoint'),
  settingModel: document.getElementById('setting-model'),
  settingArmDuration: document.getElementById('setting-arm-duration'),
  settingMaxSteps: document.getElementById('setting-max-steps'),
  settingMaxDuration: document.getElementById('setting-max-duration'),
  settingStepApproval: document.getElementById('setting-step-approval'),
  settingDryRun: document.getElementById('setting-dry-run'),
  btnSaveSettings: document.getElementById('btn-save-settings'),

  // Modal Dialog
  modalConfirm: document.getElementById('modal-confirm'),
  modalTitle: document.getElementById('modal-title'),
  modalMessage: document.getElementById('modal-message'),
  btnModalCancel: document.getElementById('btn-modal-cancel'),
  btnModalProceed: document.getElementById('btn-modal-proceed'),

  // Toasts
  toastContainer: document.getElementById('toast-container')
};

// Panel Local State
let localState = {
  armed: false,
  armedUntil: 0,
  killSwitch: false,
  activeTabId: null,
  activeTabUrl: '',
  timerInterval: null,
  cachedLogs: [],
  lastSanitizedText: '',
  modalCallback: null
};

// Commands requiring text data
const DATA_COMMANDS = new Set([
  'set_directive',
  'sanitize_content',
  'sanitize_network',
  'run_agent_plan',
  'execute_action_loop'
]);

/**
 * Initialize Panel Application
 */
async function init() {
  initTheme();
  initTabs();
  initEventListeners();
  updateExecuteBtn();
  await refreshActiveTab();
  await syncStateWithWorker();
  await loadSettings();
  startArmTicker();
}

/**
 * Theme Initialization & Toggle
 */
function initTheme() {
  const savedTheme = localStorage.getItem('sentinel_theme');
  const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;

  if (savedTheme === 'light' || (!savedTheme && !prefersDark)) {
    document.body.classList.add('light-theme');
  }

  const updateThemeTitle = () => {
    const isLight = document.body.classList.contains('light-theme');
    if (elements.themeToggle) {
      elements.themeToggle.title = isLight ? 'Switch to Dark Theme' : 'Switch to Light Theme';
      elements.themeToggle.setAttribute('aria-label', elements.themeToggle.title);
    }
  };
  updateThemeTitle();

  elements.themeToggle?.addEventListener('click', () => {
    document.body.classList.toggle('light-theme');
    const isLight = document.body.classList.contains('light-theme');
    localStorage.setItem('sentinel_theme', isLight ? 'light' : 'dark');
    updateThemeTitle();
    showToast(isLight ? 'Light theme activated' : 'Dark theme activated', 'info');
  });
}

/**
 * Accessible Tab Switching
 */
function initTabs() {
  elements.tabButtons.forEach((btn, index) => {
    btn.addEventListener('click', () => switchTab(btn.getAttribute('aria-controls')));

    // Keyboard navigation (ArrowLeft / ArrowRight)
    btn.addEventListener('keydown', (e) => {
      let targetIndex = null;
      if (e.key === 'ArrowRight') {
        targetIndex = (index + 1) % elements.tabButtons.length;
      } else if (e.key === 'ArrowLeft') {
        targetIndex = (index - 1 + elements.tabButtons.length) % elements.tabButtons.length;
      }
      if (targetIndex !== null) {
        elements.tabButtons[targetIndex].focus();
        switchTab(elements.tabButtons[targetIndex].getAttribute('aria-controls'));
      }
    });
  });
}

function switchTab(panelId) {
  elements.tabButtons.forEach((btn) => {
    const isSelected = btn.getAttribute('aria-controls') === panelId;
    btn.setAttribute('aria-selected', isSelected ? 'true' : 'false');
  });

  elements.tabPanels.forEach((panel) => {
    panel.classList.toggle('active', panel.id === panelId);
  });

  if (panelId === 'panel-audit') {
    loadAuditLogs();
  }
}

/**
 * Toast Notifications
 */
function showToast(message, type = 'info') {
  if (!elements.toastContainer) return;
  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;
  toast.textContent = message;
  elements.toastContainer.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    setTimeout(() => toast.remove(), 200);
  }, 3500);
}

/**
 * Sync Active Tab from lastFocusedWindow
 */
async function refreshActiveTab() {
  try {
    if (chrome?.tabs) {
      const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
      if (tab && tab.id) {
        localState.activeTabId = tab.id;
        localState.activeTabUrl = tab.url || '';
        try {
          const parsed = new URL(tab.url);
          if (elements.currentSiteDomain) {
            elements.currentSiteDomain.textContent = parsed.hostname || tab.url;
          }
        } catch {
          if (elements.currentSiteDomain) elements.currentSiteDomain.textContent = tab.url || 'None';
        }
      }
    }
  } catch (err) {
    console.error('Failed to query active tab:', err);
  }
}

/**
 * Synchronize state with Service Worker via ping
 */
async function syncStateWithWorker() {
  try {
    const response = await chrome.runtime.sendMessage({ type: 'ping' });
    if (response && response.type === 'pong') {
      localState.armed = Boolean(response.armed);
      localState.armedUntil = Number(response.armedUntil) || 0;
      localState.killSwitch = Boolean(response.killSwitch);
      renderStatus();
    }
  } catch {
    updateStatusPill('disconnected', 'Worker Sleeping');
  }
}

function setArmLabelStatus(label, colorVar = null) {
  if (!elements.armLabel) return;
  const strong = document.createElement('strong');
  strong.textContent = label;
  if (colorVar) {
    strong.style.color = colorVar;
  }
  elements.armLabel.replaceChildren(document.createTextNode('Status: '), strong);
}

/**
 * Update Header Status Pill
 */
function renderStatus() {
  if (localState.killSwitch) {
    updateStatusPill('locked', 'LOCKED (KILL)');
    elements.btnToggleArm.disabled = true;
    elements.btnToggleArm.textContent = 'Kill Engaged';
    setArmLabelStatus('LOCKED', 'var(--accent-danger)');
    elements.armCountdown.style.display = 'none';
    return;
  }

  elements.btnToggleArm.disabled = false;

  const now = Date.now();
  if (localState.armed && localState.armedUntil > now) {
    updateStatusPill('armed', 'ARMED');
    elements.btnToggleArm.classList.add('armed');
    elements.btnToggleArm.textContent = 'Disarm';
    setArmLabelStatus('ARMED', 'var(--accent-warning)');
    elements.armCountdown.style.display = 'inline-flex';
  } else {
    localState.armed = false;
    updateStatusPill('disarmed', 'DISARMED');
    elements.btnToggleArm.classList.remove('armed');
    elements.btnToggleArm.textContent = 'Arm Operator (5m)';
    setArmLabelStatus('Disarmed');
    elements.armCountdown.style.display = 'none';
  }
}

function updateStatusPill(className, label) {
  if (!elements.statusPill || !elements.statusText) return;
  elements.statusPill.className = `status-pill ${className}`;
  elements.statusText.textContent = label;
}

/**
 * Timer Ticker for Auto-Disarm Countdown
 */
function startArmTicker() {
  if (localState.timerInterval) clearInterval(localState.timerInterval);

  localState.timerInterval = setInterval(() => {
    if (!localState.armed || localState.killSwitch) {
      if (elements.armCountdown) elements.armCountdown.style.display = 'none';
      return;
    }

    const remainingMs = localState.armedUntil - Date.now();
    if (remainingMs <= 0) {
      localState.armed = false;
      renderStatus();
      showToast('Operator session timed out: Auto-disarmed', 'info');
      return;
    }

    const totalSeconds = Math.ceil(remainingMs / 1000);
    const mins = Math.floor(totalSeconds / 60).toString().padStart(2, '0');
    const secs = (totalSeconds % 60).toString().padStart(2, '0');
    if (elements.armCountdown) {
      elements.armCountdown.textContent = `${mins}:${secs}`;
    }
  }, 1000);
}

/**
 * Arm / Disarm Toggle Handler
 */
async function toggleArm() {
  if (localState.armed) {
    // Disarm
    const res = await chrome.runtime.sendMessage({ command: 'disarm_operator' });
    if (res?.success) {
      localState.armed = false;
      localState.armedUntil = 0;
      renderStatus();
      showToast('Operator voluntarily disarmed', 'info');
    }
  } else {
    // Arm
    const durationMs = Number(elements.settingArmDuration?.value) || 300000;
    const res = await chrome.runtime.sendMessage({
      command: 'arm_operator',
      data: { durationMs }
    });
    if (res?.success) {
      localState.armed = true;
      localState.armedUntil = res.armedUntil;
      renderStatus();
      showToast(`Operator armed for ${Math.round(durationMs / 60000)} minutes`, 'info');
    }
  }
}

/**
 * Emergency Kill Switch Trigger
 */
async function triggerKillSwitch() {
  try {
    const res = await chrome.runtime.sendMessage({ command: 'kill_switch' });
    if (res?.success) {
      localState.killSwitch = true;
      localState.armed = false;
      localState.armedUntil = 0;
      renderStatus();
      showToast('EMERGENCY KILL SWITCH ENGAGED: All actions stopped', 'error');
      appendStreamCard('KILL SWITCH TRIGGERED', 'Emergency halt executed. Disarm to reset.', 'untrusted');
    }
  } catch (err) {
    showToast(`Kill switch failed: ${err.message}`, 'error');
  }
}

/**
 * Append Result to Chat Stream
 */
function appendStreamCard(title, content, type = 'trusted') {
  if (elements.streamEmpty) {
    elements.streamEmpty.style.display = 'none';
  }

  const card = document.createElement('div');
  card.className = 'stream-card';

  const header = document.createElement('div');
  header.className = 'card-header';

  const badge = document.createElement('span');
  badge.className = `badge ${type === 'trusted' ? 'badge-trusted' : 'badge-untrusted'}`;
  badge.textContent = type === 'trusted' ? 'Trusted (Operator)' : 'Untrusted (Page)';

  const time = document.createElement('span');
  time.style.fontSize = '10px';
  time.style.color = 'var(--text-muted)';
  time.textContent = new Date().toLocaleTimeString();

  header.appendChild(badge);
  header.appendChild(time);

  const titleEl = document.createElement('div');
  titleEl.style.fontWeight = '700';
  titleEl.style.marginBottom = '4px';
  titleEl.textContent = title;

  const body = document.createElement('div');
  body.className = 'card-body';
  body.textContent = typeof content === 'string' ? content : JSON.stringify(content, null, 2);

  card.appendChild(header);
  card.appendChild(titleEl);
  card.appendChild(body);

  elements.resultStream.appendChild(card);
  elements.resultStream.scrollTop = elements.resultStream.scrollHeight;
}

/**
 * Paste Fencing Handler
 */
async function handlePaste() {
  try {
    const clipboardText = await navigator.clipboard.readText();
    const sanitized = sanitizeText(clipboardText);

    if (sanitized.verdict === 'UNSAFE') {
      showToast('Paste rejected: Unsafe content or injection patterns detected', 'error');
      return;
    }

    const fenced = `⟦DATA⟧${sanitized.text}⟦/DATA⟧`;
    const area = elements.commandData;
    const start = area.selectionStart;
    const end = area.selectionEnd;
    area.value = area.value.substring(0, start) + fenced + area.value.substring(end);
    area.selectionStart = area.selectionEnd = start + fenced.length;

    showToast('Pasted content sanitized and fenced', 'info');
    updateExecuteBtn();
  } catch (err) {
    showToast(`Paste failed: ${err.message}`, 'error');
  }
}

/**
 * Execute Command
 */
async function executeCommand() {
  const command = elements.commandSelect.value;
  const data = elements.commandData.value;

  if (!command) return;

  await refreshActiveTab();

  const message = {
    command,
    tabId: localState.activeTabId,
    data: DATA_COMMANDS.has(command) ? data : null
  };

  elements.btnExecute.disabled = true;
  showToast(`Executing ${command}...`, 'info');

  try {
    const response = await chrome.runtime.sendMessage(message);

    if (response?.requiresConfirmation) {
      // Show confirmation modal
      showConfirmationModal(response.action, response.target, async () => {
        message.confirmation = true;
        const confirmedRes = await chrome.runtime.sendMessage(message);
        handleCommandResponse(command, confirmedRes);
      });
      return;
    }

    if (response?.error) {
      appendStreamCard(`Command '${command}' Failed`, response.error, 'untrusted');
      showToast(response.error, 'error');
      return;
    }

    handleCommandResponse(command, response);
  } catch (err) {
    appendStreamCard(`Error in '${command}'`, err.message, 'untrusted');
    showToast(err.message, 'error');
  } finally {
    updateExecuteBtn();
  }
}

function handleCommandResponse(command, response) {
  if (command === 'read_page' && response.data) {
    appendStreamCard('Page Read Extracted', response.data.delimitedText || response.data.text, 'untrusted');
    renderScanResults(response.data);
    showToast('Page content read & sanitized', 'info');
  } else if (command === 'screenshot' && response.screenshot) {
    appendStreamCard('Screenshot Captured', 'Base64 image stream loaded successfully', 'trusted');
    showToast('Screenshot taken', 'info');
  } else if (command === 'run_agent_plan') {
    appendStreamCard('Agent Plan Generated (Ollama/Mistral)', response.plan || [], 'trusted');
    showToast('Agent plan generated', 'info');
  } else if (command === 'execute_action_loop') {
    const isSuccess = response.status === 'COMPLETED' || response.status === 'MAX_STEPS_REACHED';
    appendStreamCard(`Action Loop Result [${response.status}]`, response.results || [], isSuccess ? 'trusted' : 'untrusted');
    showToast(`Action loop: ${response.status}`, isSuccess ? 'info' : 'error');
  } else {
    appendStreamCard(`Command: ${command}`, response, 'trusted');
    showToast('Command executed successfully', 'info');
  }
}

/**
 * Render Page Scan Metrics and Diff
 */
function renderScanResults(data) {
  if (!data) return;
  localState.lastSanitizedText = data.text || '';

  const findings = data.findings || {};
  const isUnsafe = data.verdict === 'UNSAFE';

  if (elements.metricVerdict) {
    elements.metricVerdict.textContent = data.verdict;
    elements.metricVerdict.className = `metric-val ${isUnsafe ? 'alert' : 'safe'}`;
  }
  if (elements.metricHidden) {
    elements.metricHidden.textContent = findings.hiddenChars || 0;
  }
  if (elements.metricInjections) {
    elements.metricInjections.textContent = findings.injectionSpans?.length || 0;
  }
  if (elements.metricSecrets) {
    elements.metricSecrets.textContent = findings.secretRedactions || 0;
  }

  // Render Diff Output safely with pinned DOMPurify (RETURN_DOM_FRAGMENT, no innerHTML)
  if (elements.scanDiffOutput) {
    if (data.delimitedText) {
      const escaped = data.delimitedText
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
      
      // Highlight untrusted injection spans safely
      const highlighted = escaped
        .replace(/⟦UNTRUSTED-INSTRUCTION⟧/g, '<span style="background:rgba(239,68,68,0.2);color:#ef4444;font-weight:bold;padding:1px 3px;border-radius:2px;">')
        .replace(/⟦\/UNTRUSTED-INSTRUCTION⟧/g, '</span>')
        .replace(/⟦UNTRUSTED_PAGE_DATA⟧/g, '<span style="color:#f59e0b;font-weight:bold;">⟦UNTRUSTED_PAGE_DATA⟧</span>')
        .replace(/⟦\/UNTRUSTED_PAGE_DATA⟧/g, '<span style="color:#f59e0b;font-weight:bold;">⟦/UNTRUSTED_PAGE_DATA⟧</span>');
      
      const fragment = DOMPurify.sanitize(highlighted, { RETURN_DOM_FRAGMENT: true });
      elements.scanDiffOutput.replaceChildren(fragment);
    } else {
      const em = document.createElement('em');
      em.textContent = 'Clean content. No injections detected.';
      elements.scanDiffOutput.replaceChildren(em);
    }
  }
}

/**
 * Page Scan Tab Action
 */
async function scanActiveTab() {
  elements.btnScanNow.disabled = true;
  showToast('Scanning current tab...', 'info');
  try {
    await refreshActiveTab();
    const res = await chrome.runtime.sendMessage({
      command: 'read_page',
      tabId: localState.activeTabId
    });
    if (res?.data) {
      renderScanResults(res.data);
      showToast('Scan completed', 'info');
    } else if (res?.error) {
      showToast(res.error, 'error');
    }
  } catch (err) {
    showToast(`Scan failed: ${err.message}`, 'error');
  } finally {
    elements.btnScanNow.disabled = false;
  }
}

/**
 * Audit Log Management
 */
async function loadAuditLogs() {
  try {
    const res = await chrome.runtime.sendMessage({ command: 'get_audit_log' });
    if (res?.success && Array.isArray(res.log)) {
      localState.cachedLogs = res.log;
      renderAuditTable();
    }
  } catch (err) {
    console.error('Failed to load audit logs:', err);
  }
}

function renderAuditTable() {
  if (!elements.auditTbody) return;
  elements.auditTbody.replaceChildren();

  const filter = elements.auditFilterSelect.value;
  const filtered = localState.cachedLogs.filter((entry) => {
    if (filter === 'ALL') return true;
    if (filter === 'DENIED') return entry.decision === 'DENIED' || entry.decision === 'BLOCKED';
    if (filter === 'ARMED') return entry.decision === 'ARMED' || entry.decision === 'DISARMED';
    return entry.decision === filter;
  });

  if (filtered.length === 0) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 4;
    cell.style.textAlign = 'center';
    cell.style.color = 'var(--text-muted)';
    cell.textContent = 'No matching audit records.';
    row.appendChild(cell);
    elements.auditTbody.appendChild(row);
    return;
  }

  // Render newest logs first
  filtered.slice(-100).reverse().forEach((item) => {
    const tr = document.createElement('tr');

    const tdTime = document.createElement('td');
    tdTime.textContent = item.isoTime ? item.isoTime.substring(11, 19) : 'N/A';

    const tdCommand = document.createElement('td');
    tdCommand.textContent = item.command;

    const tdDecision = document.createElement('td');
    tdDecision.className = `decision-${item.decision}`;
    tdDecision.textContent = item.decision;

    const tdDetails = document.createElement('td');
    tdDetails.textContent = typeof item.details === 'string' ? item.details : JSON.stringify(item.details);
    tdDetails.style.maxWidth = '150px';
    tdDetails.style.overflow = 'hidden';
    tdDetails.style.textOverflow = 'ellipsis';

    tr.appendChild(tdTime);
    tr.appendChild(tdCommand);
    tr.appendChild(tdDecision);
    tr.appendChild(tdDetails);
    elements.auditTbody.appendChild(tr);
  });
}

function exportAuditJson() {
  const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(localState.cachedLogs, null, 2));
  const dl = document.createElement('a');
  dl.setAttribute('href', dataStr);
  dl.setAttribute('download', `sentinel-audit-log-${Date.now()}.json`);
  dl.click();
  showToast('Audit log JSON exported', 'info');
}

/**
 * Confirmation Modal Helper
 */
function showConfirmationModal(action, target, onProceed) {
  elements.modalTitle.textContent = `Confirm Action: ${action}`;
  elements.modalMessage.textContent = `Dangerous action '${action}' requested on target: ${JSON.stringify(target || 'current tab')}. Proceed with execution?`;
  localState.modalCallback = onProceed;
  elements.modalConfirm.classList.add('open');
}

function closeModal() {
  elements.modalConfirm.classList.remove('open');
  localState.modalCallback = null;
}

/**
 * Settings Persistence
 */
async function loadSettings() {
  if (chrome?.storage?.local) {
    const data = await chrome.storage.local.get(['sentinel_settings']);
    if (data.sentinel_settings) {
      const s = data.sentinel_settings;
      if (elements.settingEndpoint && s.endpoint) elements.settingEndpoint.value = s.endpoint;
      if (elements.settingModel && s.model) elements.settingModel.value = s.model;
      if (elements.settingArmDuration && s.armDuration) elements.settingArmDuration.value = s.armDuration;
      if (elements.settingMaxSteps && s.maxSteps) elements.settingMaxSteps.value = s.maxSteps;
      if (elements.settingMaxDuration && s.maxDuration) elements.settingMaxDuration.value = s.maxDuration;
      if (elements.settingStepApproval && s.stepApproval !== undefined) elements.settingStepApproval.checked = s.stepApproval;
      if (elements.settingDryRun && s.dryRun !== undefined) elements.settingDryRun.checked = s.dryRun;
    }
  }
}

async function saveSettings() {
  const settings = {
    endpoint: elements.settingEndpoint.value.trim(),
    model: elements.settingModel.value.trim(),
    armDuration: Number(elements.settingArmDuration.value),
    maxSteps: Number(elements.settingMaxSteps?.value) || 10,
    maxDuration: Number(elements.settingMaxDuration?.value) || 60,
    stepApproval: elements.settingStepApproval.checked,
    dryRun: elements.settingDryRun.checked
  };

  if (chrome?.storage?.local) {
    await chrome.storage.local.set({ sentinel_settings: settings });
    showToast('Runtime settings saved successfully', 'info');
  }
}

/**
 * Update Execute Button State
 */
function updateExecuteBtn() {
  const cmd = elements.commandSelect.value;
  const needsData = DATA_COMMANDS.has(cmd);
  elements.dataInputRow.style.display = needsData ? 'block' : 'none';
  elements.btnPaste.style.display = needsData ? 'inline-flex' : 'none';

  if (!cmd) {
    elements.btnExecute.disabled = true;
    return;
  }

  if (needsData) {
    elements.btnExecute.disabled = !elements.commandData.value.trim();
  } else {
    elements.btnExecute.disabled = false;
  }
}

/**
 * Event Listeners Initialization
 */
function initEventListeners() {
  elements.btnToggleArm?.addEventListener('click', toggleArm);
  elements.btnKill?.addEventListener('click', triggerKillSwitch);

  elements.commandSelect?.addEventListener('change', updateExecuteBtn);
  elements.commandData?.addEventListener('input', updateExecuteBtn);
  elements.btnPaste?.addEventListener('click', handlePaste);
  elements.btnExecute?.addEventListener('click', executeCommand);

  elements.btnScanNow?.addEventListener('click', scanActiveTab);
  elements.btnCopySanitized?.addEventListener('click', () => {
    if (localState.lastSanitizedText) {
      navigator.clipboard.writeText(localState.lastSanitizedText);
      showToast('Sanitized text copied to clipboard', 'info');
    }
  });

  elements.auditFilterSelect?.addEventListener('change', renderAuditTable);
  elements.btnExportAudit?.addEventListener('click', exportAuditJson);
  elements.btnClearAudit?.addEventListener('click', () => {
    showConfirmationModal('clear_audit_log', 'All recorded audit records', async () => {
      await chrome.runtime.sendMessage({ command: 'clear_audit_log' });
      await loadAuditLogs();
      showToast('Audit log wiped', 'info');
    });
  });

  elements.btnSaveSettings?.addEventListener('click', saveSettings);

  // Modal Buttons & Keyboard
  elements.btnModalCancel?.addEventListener('click', closeModal);
  elements.btnModalProceed?.addEventListener('click', () => {
    if (localState.modalCallback) localState.modalCallback();
    closeModal();
  });

  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && elements.modalConfirm.classList.contains('open')) {
      closeModal();
    }
  });
}

// Bootstrap Panel
document.addEventListener('DOMContentLoaded', init);
