// Background service worker for phishing detection extension

// Handle extension installation
chrome.runtime.onInstalled.addListener(function() {
    console.log('Phishing Detection Extension installed');
    
    // Set default state
    chrome.storage.local.set({ analysisEnabled: false });
});

// Handle messages from content scripts or popup
chrome.runtime.onMessage.addListener(function(request, sender, sendResponse) {
    if (request.action === 'getStatus') {
        chrome.storage.local.get(['analysisEnabled'], function(result) {
            sendResponse({ enabled: result.analysisEnabled || false });
        });
        return true; // Keep message channel open for async response
    }
});

// Optional: Handle tab updates to inject content script if needed
chrome.tabs.onUpdated.addListener(function(tabId, changeInfo, tab) {
    if (changeInfo.status === 'complete' && tab.url && tab.url.startsWith('http')) {
        // Content script will handle injection based on stored state
        console.log('Tab updated:', tab.url);
    }
});
