# Sentinel Operator Bridge (MV3) - Comprehensive Security & Architecture Audit

**Target Version:** 1.1.0 (Base) → 1.2.0 (Target)  
**Evaluator:** Senior Chrome Extension Engineer & Security Reviewer  
**Date:** 2026-11-26  
**Repository:** `browsesafe-plus-plus`  
**Subpath:** `extensions/sentinel-operator-bridge/`  
**Branch:** `hardening/ui-v1.2`  

---

## 1. Executive Summary

Sentinel Operator Bridge is a Chromium Manifest V3 extension designed to act as a secure gateway for agentic web browsing. Its foundational design philosophy is that **page-derived content is untrusted data and must be sanitized deterministically before reasoning, while only verified operator-typed input may drive actions**.

The base implementation establishes solid foundations:
- A tolerant custom HTML tokenizer and sanitization pipeline (`src/lib/sanitize_content.js`) with entity decoding, tag/attribute removal, hidden content stripping, injection wrapping, and secret redaction.
- Strict rejection of action primitives (`click`, `fill`, `navigate`, etc.) in the baseline.
- Elimination of `innerHTML`, `eval`, and `new Function` in the UI panel.

However, a rigorous security and lifecycle review reveals **critical architectural vulnerabilities, missing extension permissions, broken origin validations, and service worker state volatilization** that must be resolved in Phase 1 before extending functionality.

---

## 2. Repository Mapping

```
extensions/sentinel-operator-bridge/
├── manifest.json              # MV3 extension manifest
├── icons/                     # Extension icons (16, 48, 128px png + svg)
├── src/
│   ├── background/
│   │   └── service_worker.js  # MV3 Background service worker (operator command gate)
│   ├── content/
│   │   └── content_script.js  # Content script injected into web pages (data extraction only)
│   ├── lib/
│   │   ├── patterns.js        # Regex tables for invisible chars, injection keywords, secrets
│   │   ├── sanitize_content.js# Tolerant HTML tokenizer, secret redactor, entity decoder
│   │   └── sanitize_network.js# Network metadata reducer & header sanitizer
│   └── panel/
│       ├── panel.html         # Sidebar operator UI
│       ├── panel.css          # Baseline styling
│       └── panel.js           # UI logic, paste-fencer, message sender
└── tests/
    └── test_sanitize.test.mjs # 31 unit tests validating sanitize_content.js
```

---

## 3. Permissions & Host Permissions Audit

### 3.1 Current Manifest Configuration
```json
"permissions": [
  "sidePanel",
  "scripting",
  "activeTab"
],
"host_permissions": []
```

### 3.2 Permission Evaluation

| Permission | Status | Justification & Risk Analysis | Recommended Action |
| :--- | :--- | :--- | :--- |
| `sidePanel` | **Justified** | Required to display the operator UI panel (`chrome.sidePanel`) in Chromium 114+. | **Keep**; configure proper default behavior with `chrome.sidePanel.setPanelBehavior`. |
| `scripting` | **Justified** | Used in `service_worker.js` via `chrome.scripting.executeScript` to extract DOM text from the target tab. Combined with `activeTab`, it avoids broad host permissions. | **Keep**; strictly restrict execution targets to active validated tabs. |
| `activeTab` | **Justified** | Provides transient host access to the active tab upon explicit operator gesture, adhering to the principle of least privilege. | **Keep**; enforce as primary access mechanism over `<all_urls>`. |
| `storage` | **CRITICAL: MISSING** | `panel.js` calls `chrome.storage.local.get` (line 355) and `chrome.storage.local.set` (line 366). Because `storage` is missing from `manifest.json`, runtime exceptions occur on state persistence! | **Add** `"storage"` permission to `manifest.json`. Use `chrome.storage.session` for ephemeral secrets and session states. |
| `tabs` / `captureVisibleTab` | **Potential Gap** | `service_worker.js` uses `chrome.tabs.query` and `chrome.tabs.captureVisibleTab` for the `screenshot` command. While `activeTab` allows screenshotting the active tab, calling `tabs.captureVisibleTab(null)` without robust tab resolution can throw. | **Clarify / Guard**; maintain least privilege via `activeTab`, ensuring window ID is explicitly passed. |
| `host_permissions` | **Empty** | Currently empty. However, `content_scripts` statically declares `"matches": ["*://*/*"]`. | Statically injecting content scripts on all URLs runs code on every page. Recommend moving to dynamic script injection via `scripting.executeScript` or using `optional_host_permissions` with explicit per-site toggles. |
| `declarativeNetRequest` | **Needed for Phase 1** | Phase 1 requires data-exfiltration guards and network blocking to non-allowlisted domains. | **Request to add** in Phase 1 for out-of-band network restriction. |

---

## 4. Message Channels & Sender Validation Audit

Three distinct message channels exist across the extension contexts:

### 4.1 Service Worker (`service_worker.js` -> `chrome.runtime.onMessage`)

#### Identified Flaws:
1. **Broken Panel Detection Logic (`isFromPanel`)**:
   ```javascript
   function isFromPanel(sender) {
     return sender.url && sender.url.includes('sidepanel.html');
   }
   ```
   **Defect:** The actual panel file in `manifest.json` and on disk is `src/panel/panel.html`, **NOT** `sidepanel.html`! As a result, `isFromPanel(sender)` evaluates to `false` for the real side panel!
2. **Insecure Fallback Bypass (`!sender.tab`)**:
   ```javascript
   // Handle messages from panel (operator)
   if (isFromPanel(sender) || !sender.tab) {
     const { command, data } = message;
     ...
   }
   ```
   **Security Exposure:** Because `isFromPanel(sender)` is always `false`, the code relies entirely on `!sender.tab`. Any message arriving without a `sender.tab` (such as any background script, external extension frame, or extension context) is unconditionally treated as a **trusted operator command**.
3. **No Sender Extension ID Validation**:
   `sender.id === chrome.runtime.id` is never checked. If another extension or external context sends a message, or if `externally_connectable` were inadvertently configured, arbitrary senders could invoke operator commands.
4. **No Origin / URL Schema Verification**:
   The sender URL must be strictly validated using `chrome.runtime.getURL('src/panel/panel.html')`.
5. **No Schema Validation on Payloads**:
   The listener blindly accepts `{ command, data }`. Missing, malformed, or prototype-polluting payloads are not rejected by schema validation.
6. **Unhandled Ping Message**:
   `panel.js` sends `{ type: 'ping' }`, but the service worker only processes `command` under `ALLOWED_COMMANDS`. The ping falls through to `{ error: "Command 'undefined' not allowed" }`, causing UI status discrepancies.

### 4.2 Content Script (`content_script.js` -> `chrome.runtime.onMessage`)

- Listens for `get_page_content` and responds with `document.documentElement.outerHTML`.
- Does not check `sender.id === chrome.runtime.id`.
- Contains a `MutationObserver` that automatically sends `dom_mutation` messages when mutations exceed 50, but has no throttling or rate limiting, enabling potential IPC flooding.

### 4.3 Panel (`panel.js` -> `chrome.runtime.onMessage`)

- Listens for `state_update` messages.
- Does not verify that the message sender is `chrome.runtime.id`.

### 4.4 `externally_connectable` & `window.postMessage`

- `externally_connectable` is not declared in `manifest.json` (defaults to internal extension only in MV3).
- `window.postMessage` is not used.
- **Recommendation:** Explicitly lock down `externally_connectable: { "ids": [] }` if supported, or ensure strict `sender.id === chrome.runtime.id` checks across all listeners.

---

## 5. Code Execution & DOM Injection Vectors

| Vector | File & Line | Usage | Risk Level |
| :--- | :--- | :--- | :--- |
| `innerHTML` | `panel.js`, `content_script.js`, `service_worker.js` | **None** found in code execution paths. | **Zero** (Compliant) |
| `outerHTML` | `service_worker.js:138`, `content_script.js:22` | Read-only access to HTML string for sanitization. | **Safe** (Read-only) |
| `eval` / `new Function` | All files | **None** found. | **Zero** (Compliant) |
| Inline Scripts | `panel.html` | Only `<script type="module" src="...">`. No inline code blocks. | **Zero** (Compliant) |
| Remote Code | All files | CSP explicitly enforces `script-src 'self'`. | **Zero** (Compliant) |
| DOM Writes | `panel.js:298-304` | Uses `document.createElement` and `div.textContent = message`. | **Safe** |

**Observation:** While DOM insertion is currently safe via `textContent`, Phase 2 requires rendering sanitized HTML diffs and threat badges. Introducing DOM manipulation will require pinned, bundled **DOMPurify** to maintain this guarantee.

---

## 6. Operator Command Gate Enforcement & Bypass Analysis

### 6.1 Enforcement Location
The gate is implemented in `src/background/service_worker.js` via `ALLOWED_COMMANDS` set and message listener routing.

### 6.2 Bypass Analysis & Exploitation Vectors

1. **Bypass via Extension-Context Message Injection**:
   Because `service_worker.js` grants operator privileges when `!sender.tab` is true without verifying `sender.url === chrome.runtime.getURL('src/panel/panel.html')` and `sender.id === chrome.runtime.id`, any script capable of sending an internal extension message without an associated tab (e.g., if another extension page or offscreen document is added) immediately inherits root operator command capabilities.
2. **Missing State Confirmation for Dangerous Primitives**:
   Even if the gate were restricted to the panel, there is no session arming state, confirmation gate, or user prompt. An automated script in the panel context could fire commands in rapid succession without human-in-the-loop verification.
3. **Absence of Kill-Switch**:
   If an agent loop or background task enters a runaway state, there is currently no hard interrupt to immediately abort operations and revoke active permissions.

---

## 7. Service Worker Lifecycle ("Inactive") & Startup Bugs

### 7.1 Why the Service Worker shows "Inactive"
In Chromium Manifest V3, background service workers do not run continuously; they are event-driven and enter an **idle/sleep state ("Inactive")** after approximately 30 seconds of inactivity.

### 7.2 Root Causes of State Loss and Startup Failures:
1. **Volatile In-Memory Global State**:
   ```javascript
   let state = {
     captureActive: false,
     capturedContent: [],
     directives: [],
     currentTab: null
   };
   ```
   All critical session state is held in JavaScript memory in `service_worker.js`. When the service worker goes inactive, **all state is permanently erased**. Upon the next event (e.g., clicking a button or receiving a page event), the service worker restarts with empty directives, inactive capture, and null tab pointers.
2. **Missing `storage` Permission**:
   `panel.js` contains code to save/load state via `chrome.storage.local`, but this fails silently or throws because `"storage"` is omitted from `permissions` in `manifest.json`.
3. **No Service Worker State Hydration**:
   The service worker never attempts to persist its state to `chrome.storage` nor hydrate itself from `chrome.storage` upon startup.
4. **Invalid Manifest Properties**:
   `side_panel.allowed_paths` in `manifest.json` is not a valid Chrome MV3 schema field and generates a warning during extension loading.
5. **Panel Ping Desynchronization**:
   `panel.js` calls `chrome.runtime.sendMessage({ type: 'ping' })` to test service worker readiness. Because the service worker does not recognize `{ type: 'ping' }` as an allowed command, it responds with an error, causing the panel to display misleading status indicators.
6. **Active Tab Resolution in Side Panel**:
   Calling `chrome.tabs.query({ active: true, currentWindow: true })` from within a service worker when the operator is actively interacting with the side panel can fail or return the side panel window ID rather than the browser content window. `lastFocusedWindow: true` is required.

---

## 8. Summary of Architectural Vulnerabilities

| Vulnerability ID | Component | Severity | Description |
| :--- | :--- | :--- | :--- |
| **VULN-01** | `service_worker.js` | **HIGH** | `isFromPanel` checks wrong URL filename (`sidepanel.html` vs `panel.html`), creating a fallback on `!sender.tab` that trusts any tab-less message. |
| **VULN-02** | `service_worker.js` | **HIGH** | Sender ID (`sender.id === chrome.runtime.id`) is never validated, allowing potential cross-extension message injection. |
| **VULN-03** | `service_worker.js` | **HIGH** | Service worker relies on volatile global variables; going "Inactive" destroys all directives, capture buffers, and operational state. |
| **VULN-04** | `manifest.json` | **MEDIUM** | Missing `"storage"` permission prevents `panel.js` state persistence and throws runtime errors. |
| **VULN-05** | `service_worker.js` | **MEDIUM** | Inability to handle `{ type: 'ping' }` causes status check failure on panel initialization. |
| **VULN-06** | `service_worker.js` | **MEDIUM** | Lack of strict schema validation (Zod/hand-written) on message payloads allows unvalidated command arguments. |
| **VULN-07** | Architecture | **MEDIUM** | Absence of session arm/disarm timeout and emergency kill-switch. |
| **VULN-08** | Architecture | **MEDIUM** | Missing data exfiltration guards (outbound network requests to unlisted domains are unmonitored). |

---

## 9. Comprehensive Implementation Plan (Phases 1 - 4)

Below is the structured roadmap for executing the hardening, redesign, integration, and verification phases.

```mermaid
flowchart TD
    A["Phase 0: Audit & Plan (Current)"] --> B["Phase 1: Security Hardening"]
    B --> C["Phase 2: UI/UX Redesign"]
    C --> D["Phase 3: Agent-Browsing Readiness"]
    D --> E["Phase 4: Comprehensive Verification"]
```

### Phase 1: Security Hardening
- [ ] **Task 1.1: Manifest Hardening**
  - Add `"storage"` to permissions.
  - Fix `side_panel` schema in `manifest.json` (remove invalid `allowed_paths`).
  - Configure strict CSP: `script-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'`.
  - Configure `optional_host_permissions` / per-domain access.
- [ ] **Task 1.2: Sender & Message Verification**
  - Implement strict sender validation: `sender.id === chrome.runtime.id` and exact URL match against `chrome.runtime.getURL('src/panel/panel.html')`.
  - Implement a type-safe message schema validator (hand-written or lightweight Zod) with strict allowlist.
  - Implement proper `{ type: 'ping' }` response in service worker.
- [ ] **Task 1.3: Service Worker Lifecycle & Persistent State**
  - Migrate all volatile global state (`captureActive`, `capturedContent`, `directives`, `armedState`) to `chrome.storage.session` and `chrome.storage.local`.
  - Add hydration on service worker startup (`chrome.runtime.onStartup` / event wake).
- [ ] **Task 1.4: Operator Gate & Safety Controls**
  - Implement session-scoped **Arm/Disarm** toggle with configurable auto-disarm timer (default: 5 minutes).
  - Implement immediate global **Kill Switch** that halts all active executions and clears running queues.
  - Add explicit confirmation modal requirements for dangerous actions (`navigate`, `click`, `type`, `download`, `form submit`, `cross-origin`).
- [ ] **Task 1.5: Sanitization Pipeline & Prompt Injection Defense**
  - Bundle and pin local **DOMPurify** (no CDN).
  - Enhance `sanitize_content.js` to strip all hidden text (`display:none`, zero-size, off-screen, same-color, aria-hidden), comments, and unicode-tag chars.
  - Wrap all untrusted page data in explicit boundary markers: `⟦UNTRUSTED_PAGE_DATA⟧` with visible threat badges.
  - Add regex and heuristic flagging for prompt injection patterns (`ignore previous`, `system:`, tool-call syntax).
- [ ] **Task 1.6: Data Exfiltration & Secret Redaction**
  - Implement per-domain network allowlist/denylist for outbound extension traffic.
  - Expand secret redaction to cover JWT, OAuth tokens, API keys, private keys, passwords.
  - Implement local append-only audit log with JSON export functionality.
- [ ] **Task 1.7: Supply Chain & Repository Hygiene**
  - Initialize `package.json` with pinned dev dependencies (linter, test runner).
  - Add GitHub Actions CI workflow (lint, typecheck/unit tests, secret scan).
  - Add `SECURITY.md` and `.github/dependabot.yml`.

### Phase 2: Sidebar UI/UX Redesign
- [ ] **Task 2.1: Design System & Theming**
  - Dark mode by default with light theme toggle and `prefers-color-scheme` support.
  - CSS variables for design tokens (4/8/12/16/24px spacing, radii, typography, neutral & accent colors).
  - Native Web Components / vanilla TypeScript structure without heavy dependencies.
  - Responsive narrow layout (320px–480px) adhering to WCAG AA contrast.
- [ ] **Task 2.2: Structural Header & Navigation**
  - Header with extension logo, dynamic status pill (**Disarmed** / **Armed** / **Locked**), and emergency **Kill Switch**.
  - Accessible tabbed navigation: **Command** | **Page Scan** | **Permissions** | **Audit Log** | **Settings**.
- [ ] **Task 2.3: Tab Implementations**
  - **Command Tab**: Chat/prompt stream with distinct visual tags for `Trusted (operator)` vs `Untrusted (page)`.
  - **Page Scan Tab**: Real-time threat summary with severity badges, count of stripped elements, and side-by-side raw vs. sanitized diff.
  - **Permissions Tab**: Per-site toggles for `read`, `act`, and `network`.
  - **Audit Log Tab**: Filterable, timestamped table with JSON download.
  - **Settings Tab**: Configuration for timeouts, model backend, and security policies.
- [ ] **Task 2.4: Interactive Polish & Accessibility**
  - Confirmation modal for gated actions.
  - Toast notifications, loading skeletons, empty states.
  - Complete keyboard navigation (Tab/Shift-Tab, arrow keys) and ARIA live regions.
  - Complete crisp SVG icon set (16, 32, 48, 128px).

### Phase 3: Agent-Browsing Readiness
- [ ] **Task 3.1: Pluggable Backend Adapter**
  - Implement unified `ModelAdapter` interface supporting local LLMs (Ollama, Mistral) and cloud endpoints.
  - Default to local offline execution (`http://localhost:11434`).
  - Configure model endpoint and temperature/parameters via Settings tab.
- [ ] **Task 3.2: Bounded Action Execution Loop**
  - Enforce bounds: `max_steps` (default: 10), `max_duration_seconds` (default: 60s).
  - Step-by-step operator approval mode (default: ON).
  - Dry-run mode displaying planned actions without executing them.

### Phase 4: Comprehensive Verification & Packaging
- [ ] **Task 4.1: Unit & Security Test Suite**
  - Expand test corpus with multi-vector injection payloads (unicode tags, zero-width, invisible text, adversarial system directives, malformed HTML/CSS).
  - Validate message schema rejectors and origin validators.
- [ ] **Task 4.2: End-to-End Live Extension Testing**
  - Load unpacked extension into Chrome.
  - Test on local fixture pages containing injection vectors.
  - Verify service worker wakes and sleeps cleanly without state loss.
  - Capture test run artifacts and screenshots.
- [ ] **Task 4.3: Documentation & Release**
  - Bump extension version to `1.2.0`.
  - Update `README.md` with threat model, architecture, and installation guides.
  - Update `CHANGELOG.md` with all v1.2.0 enhancements.
