// Sentinel Operator Bridge - Content Script (Data Extraction Only)
// Injected on-demand via chrome.scripting + activeTab
// Strictly read-only: NO DOM write capabilities, NO click/fill/navigate primitives

let mutationDebounceTimer = null;
let pendingMutationCount = 0;

// Listen for data extraction requests from the service worker
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Validate sender extension ID (fail closed if sender or sender.id is missing)
  if (!sender || sender.id !== chrome.runtime.id) {
    sendResponse({ error: 'Unauthorized sender' });
    return false;
  }

  if (message?.type === 'get_page_content') {
    try {
      const html = document.documentElement.outerHTML;
      sendResponse({
        type: 'page_content',
        data: html,
        url: window.location.href,
        title: document.title
      });
    } catch (err) {
      sendResponse({ error: `DOM read failed: ${err.message}` });
    }
    return true;
  }

  sendResponse({ error: 'Unsupported message type in content script' });
  return false;
});

// Throttled observer for sudden large DOM changes (potential injection)
try {
  const observer = new MutationObserver((mutations) => {
    pendingMutationCount += mutations.length;
    if (mutationDebounceTimer) return;

    mutationDebounceTimer = setTimeout(() => {
      mutationDebounceTimer = null;
      if (pendingMutationCount > 50) {
        chrome.runtime.sendMessage({
          type: 'dom_mutation',
          count: pendingMutationCount,
          url: window.location.href
        }).catch(() => {});
      }
      pendingMutationCount = 0;
    }, 500);
  });

  if (document.body) {
    observer.observe(document.body, {
      childList: true,
      subtree: true,
      characterData: true
    });
  }
} catch {
  // Graceful fallback if MutationObserver restricted
}

console.log('Sentinel Operator Bridge content script initialized on demand');
