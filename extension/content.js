let analysisEnabled = false;
let analyzeButton = null;

// Check if analysis is enabled on page load
chrome.storage.local.get(['analysisEnabled'], function(result) {
    analysisEnabled = result.analysisEnabled || false;
    if (analysisEnabled) {
        injectAnalyzeButton();
    }
});

// Listen for messages from popup
chrome.runtime.onMessage.addListener(function(request, sender, sendResponse) {
    if (request.action === 'toggleAnalysis') {
        analysisEnabled = request.enabled;
        if (analysisEnabled) {
            injectAnalyzeButton();
        } else {
            removeAnalyzeButton();
        }
    }
});

function injectAnalyzeButton() {
    if (analyzeButton) return; // Already injected
    
    // Create the analyze button
    analyzeButton = document.createElement('button');
    analyzeButton.id = 'phishing-analyze-btn';
    analyzeButton.textContent = '🔒 Analyze Links';
    analyzeButton.style.cssText = `
        position: fixed;
        top: 20px;
        right: 20px;
        z-index: 10000;
        background-color: #007bff;
        color: white;
        border: none;
        padding: 10px 20px;
        border-radius: 5px;
        cursor: pointer;
        font-size: 14px;
        font-weight: bold;
        box-shadow: 0 2px 10px rgba(0,0,0,0.2);
        transition: background-color 0.3s;
    `;
    
    analyzeButton.addEventListener('mouseover', function() {
        this.style.backgroundColor = '#0056b3';
    });
    
    analyzeButton.addEventListener('mouseout', function() {
        this.style.backgroundColor = '#007bff';
    });
    
    analyzeButton.addEventListener('click', analyzeLinks);
    
    // Add to page
    document.body.appendChild(analyzeButton);
}

function removeAnalyzeButton() {
    if (analyzeButton) {
        analyzeButton.remove();
        analyzeButton = null;
    }
}

function analyzeLinks() {
    // Extract all visible links
    const links = [];
    const anchorTags = document.querySelectorAll('a[href]');
    
    anchorTags.forEach(link => {
        const href = link.href;
        const text = link.textContent.trim();
        
        // Only include visible links
        if (href && isElementVisible(link)) {
            links.push({
                url: href,
                text: text || href
            });
        }
    });
    
    if (links.length === 0) {
        showNotification('No links found on this page', 'info');
        return;
    }
    
    // Show loading state
    analyzeButton.textContent = '⏳ Analyzing...';
    analyzeButton.disabled = true;
    
    // Prepare data for analysis - send each link separately
    const linkDataArray = links.map(link => `${link.url} ${link.text}`);
    
    // Send to backend
    fetch('http://localhost:5000/analyze', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
        },
        body: JSON.stringify({
            links: linkDataArray
        })
    })
    .then(response => response.json())
    .then(data => {
        if (data.results && data.results.length > 0) {
            const phishingCount = data.results.filter(r => r.label === 'phishing').length;
            const benignCount = data.results.filter(r => r.label === 'benign').length;
            const totalCount = data.results.length;
            
            if (phishingCount > 0) {
                showNotification(`⚠️ ${phishingCount} phishing link(s) detected out of ${totalCount} total!`, 'warning');
                highlightSuspiciousLinks(links);
            } else {
                showNotification(`✅ All ${totalCount} links appear safe!`, 'success');
            }
        } else {
            showNotification('Analysis completed', 'info');
        }
    })
    .catch(error => {
        console.error('Error analyzing links:', error);
        showNotification('❌ Error analyzing links. Is the backend running?', 'error');
    })
    .finally(() => {
        // Reset button
        analyzeButton.textContent = '🔒 Analyze Links';
        analyzeButton.disabled = false;
    });
}

function isElementVisible(element) {
    const style = window.getComputedStyle(element);
    return style.display !== 'none' && 
           style.visibility !== 'hidden' && 
           element.offsetWidth > 0 && 
           element.offsetHeight > 0;
}

function highlightSuspiciousLinks(links) {
    // Add visual indicators to suspicious links
    links.forEach(link => {
        const element = document.querySelector(`a[href="${link.url}"]`);
        if (element) {
            element.style.border = '2px solid #dc3545';
            element.style.backgroundColor = '#f8d7da';
            element.title = '⚠️ This link was flagged as potentially suspicious';
            
            // Add a warning icon
            const warningIcon = document.createElement('span');
            warningIcon.innerHTML = '⚠️';
            warningIcon.style.cssText = `
                position: absolute;
                top: -5px;
                right: -5px;
                background: #dc3545;
                color: white;
                border-radius: 50%;
                width: 20px;
                height: 20px;
                display: flex;
                align-items: center;
                justify-content: center;
                font-size: 12px;
                z-index: 1000;
            `;
            element.style.position = 'relative';
            element.appendChild(warningIcon);
        }
    });
}

function showNotification(message, type) {
    // Remove existing notification
    const existing = document.getElementById('phishing-notification');
    if (existing) {
        existing.remove();
    }
    
    // Create notification
    const notification = document.createElement('div');
    notification.id = 'phishing-notification';
    notification.textContent = message;
    notification.style.cssText = `
        position: fixed;
        top: 80px;
        right: 20px;
        z-index: 10001;
        padding: 15px 20px;
        border-radius: 5px;
        color: white;
        font-weight: bold;
        max-width: 300px;
        word-wrap: break-word;
        box-shadow: 0 4px 15px rgba(0,0,0,0.3);
        animation: slideIn 0.3s ease-out;
    `;
    
    // Set color based on type
    switch(type) {
        case 'success':
            notification.style.backgroundColor = '#28a745';
            break;
        case 'warning':
            notification.style.backgroundColor = '#ffc107';
            notification.style.color = '#212529';
            break;
        case 'error':
            notification.style.backgroundColor = '#dc3545';
            break;
        default:
            notification.style.backgroundColor = '#17a2b8';
    }
    
    // Add animation
    const style = document.createElement('style');
    style.textContent = `
        @keyframes slideIn {
            from { transform: translateX(100%); opacity: 0; }
            to { transform: translateX(0); opacity: 1; }
        }
    `;
    document.head.appendChild(style);
    
    // Add to page
    document.body.appendChild(notification);
    
    // Auto-remove after 5 seconds
    setTimeout(() => {
        if (notification.parentNode) {
            notification.remove();
        }
    }, 5000);
}
