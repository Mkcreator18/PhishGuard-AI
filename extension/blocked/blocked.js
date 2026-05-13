document.addEventListener('DOMContentLoaded', () => {
    const params = new URLSearchParams(window.location.search);
    const targetUrl = params.get('target');
    let reasons = [];
    
    try {
        reasons = JSON.parse(decodeURIComponent(params.get('reasons') || '[]'));
    } catch (e) {
        reasons = ["Suspicious activity detected by PhishGuard Engine."];
    }

    const list = document.getElementById('reasons-list');
    reasons.forEach(reason => {
        const li = document.createElement('li');
        li.textContent = reason;
        list.appendChild(li);
    });

    // 1. Safe Escape
    document.getElementById('btn-back').addEventListener('click', () => {
        if (window.history.length > 2) {
            window.history.back();
        } else {
            window.location.href = "https://www.google.com";
        }
    });

    // 2. Toggle Advanced Menu
    document.getElementById('btn-advanced').addEventListener('click', () => {
        document.getElementById('advanced-section').classList.toggle('hidden');
    });

    // 3. Unsafe Bypass Logic
    document.getElementById('link-proceed').addEventListener('click', (e) => {
        e.preventDefault();
        if (targetUrl) {
            // Tell the background Service Worker to whitelist this URL
            chrome.runtime.sendMessage({ action: "bypass_block", url: targetUrl }, (response) => {
                if(response && response.success) {
                    window.location.href = targetUrl; // Force navigate to the danger zone
                }
            });
        }
    });
});