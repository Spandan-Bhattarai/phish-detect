document.addEventListener('DOMContentLoaded', function() {
    const enableToggle = document.getElementById('enableToggle');
    const openDashboardBtn = document.getElementById('openDashboard');
    const statusDiv = document.getElementById('status');

    // Load saved state
    chrome.storage.local.get(['analysisEnabled'], function(result) {
        const enabled = result.analysisEnabled || false;
        enableToggle.checked = enabled;
        updateStatus(enabled);
    });

    // Handle toggle change
    enableToggle.addEventListener('change', function() {
        const enabled = enableToggle.checked;
        
        // Save state
        chrome.storage.local.set({ analysisEnabled: enabled });
        
        // Update status
        updateStatus(enabled);
        
        // Send message to content script
        chrome.tabs.query({active: true, currentWindow: true}, function(tabs) {
            chrome.tabs.sendMessage(tabs[0].id, {
                action: 'toggleAnalysis',
                enabled: enabled
            });
        });
    });

    // Handle dashboard button
    openDashboardBtn.addEventListener('click', function() {
        chrome.tabs.create({ url: 'http://localhost:5000/dashboard' });
    });

    function updateStatus(enabled) {
        if (enabled) {
            statusDiv.textContent = 'Analysis Enabled';
            statusDiv.className = 'status enabled';
        } else {
            statusDiv.textContent = 'Analysis Disabled';
            statusDiv.className = 'status disabled';
        }
    }
});
