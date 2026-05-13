const API_BASE_URL = "http://127.0.0.1:5000";
let tabSecurityStates = {}; 
let bypassedUrls = new Set(); 

function isTrustedDomain(domain) {
    const trustedDomains = ['google.com', 'www.google.com', 'youtube.com', 'github.com', 'linkedin.com', 'microsoft.com', 'mail.google.com', 'bing.com', 'yahoo.com', 'phishingbox.com', 'www.phishingbox.com', 'knowbe4.com'];
    const trustedRegulatedTLDs = ['.edu', '.edu.in', '.ac.in', '.gov', '.gov.in'];
    const collegeNetwork = ['ssmrv', 'nmkrv', 'rvce', 'rvpu', 'rvengg'];

    if (trustedDomains.includes(domain)) return true;
    if (trustedRegulatedTLDs.some(tld => domain.endsWith(tld))) return true;
    if (collegeNetwork.some(college => domain.toLowerCase().includes(college))) return true;
    
    return false;
}

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
    if (details.frameId !== 0) return;
    if (details.url.startsWith('chrome://') || details.url.startsWith('chrome-extension://')) return;

    if (bypassedUrls.has(details.url)) return;

    const urlObj = new URL(details.url);
    const domain = urlObj.hostname;

    const preFlightScan = analyzeUrlString(details.url, domain, urlObj);
    
    if (isTrustedDomain(domain)) {
        tabSecurityStates[details.tabId] = preFlightScan;
        return; 
    }

    if (preFlightScan.score > 10) {
        triggerBlockPage(details.tabId, details.url, preFlightScan.findings);
        tabSecurityStates[details.tabId] = preFlightScan;
        logToHistory(preFlightScan);
        return; 
    }

    tabSecurityStates[details.tabId] = preFlightScan; 
    verifyWithAI(preFlightScan, details.tabId, details.url);
});

async function verifyWithAI(localScan, tabId, url) {
    try {
        const response = await fetch(`${API_BASE_URL}/scan/url`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(localScan)
        });
        
        const aiResult = await response.json();
        const finalScore = calculateFinalRisk(localScan.score, aiResult.ai_score);
        const riskLevel = determineRiskLevel(finalScore);
        
        const scanRecord = {
            url: url,
            domain: localScan.domain,
            timestamp: new Date().toISOString(),
            score: finalScore,
            risk: riskLevel,
            findings: localScan.findings.concat(aiResult.threats)
        };

        tabSecurityStates[tabId] = scanRecord;
        logToHistory(scanRecord);

        if (finalScore > 10) {
            triggerBlockPage(tabId, url, scanRecord.findings);
        }
    } catch (error) {
        console.warn("PhishGuard AI Server offline. Relying on local heuristics.");
    }
}

// --- NEW: LOCAL NLP TEXT ENGINE ---
function analyzeEmailText(text) {
    let score = 0;
    let findings = [];
    const lowerText = text.toLowerCase();

    const urgencyWords = ['immediately', 'urgent', 'action required', 'alert', 'warning', 'security update', 'unauthorised access', 'suspend'];
    const actionWords = ['reset password', 'change your password', 'click here', 'verify your account', 'update your billing'];
    const brandSpoofs = ['facebook', 'microsoft', 'apple', 'google', 'amazon', 'paypal', 'netflix', 'bank'];

    let urgencyCount = 0;
    urgencyWords.forEach(word => { if (lowerText.includes(word)) urgencyCount++; });
    if (urgencyCount > 0) {
        score += 35;
        findings.push(`Urgency manipulation detected (OWASP A04: Insecure Design) - Uses words like 'immediately' or 'security update' to create false panic.`);
    }

    let actionCount = 0;
    actionWords.forEach(word => { if (lowerText.includes(word)) actionCount++; });
    if (actionCount > 0) {
        score += 40;
        findings.push(`Credential harvesting lure (OWASP A01: Broken Access Control) - Contains direct requests to 'reset' or 'change' a password outside of a normal login flow.`);
    }

    let spoofCount = 0;
    brandSpoofs.forEach(word => { if (lowerText.includes(word)) spoofCount++; });
    if (spoofCount > 0 && actionCount > 0) {
        score += 25;
        findings.push(`Brand spoofing suspected (OWASP A08: Software Integrity) - Major brand name found alongside a password reset request.`);
    }

    const calculatedScore = Math.min(score, 100);

    return {
        score: calculatedScore,
        risk: determineRiskLevel(calculatedScore),
        findings: findings
    };
}

function analyzeUrlString(fullUrl, domain, urlObj) {
    let score = 0;
    let findings = [];
    
    if (isTrustedDomain(domain)) {
        return { url: fullUrl, domain: domain, score: 0, findings: [], risk: "SAFE" };
    }

    const suspiciousTLDs = ['.pro', '.top', '.xyz', '.club', '.online', '.site', '.cc', '.pw', '.tk', '.ml', '.sbs', '.icu', '.vip'];
    const riskWords = ['login', 'secure', 'auth', 'bank', 'bizness', 'business', 'verify', 'update', 'account', 'session', 'invoice', 'zelle', 'paypal'];
    const highRiskCloudHosts = ['onrender.com', 'vercel.app', 'netlify.app', 'pages.dev', 'firebaseapp.com', 'glitch.me'];
    
    if (urlObj.protocol === 'http:') {
        score += 25;
        findings.push("Insecure HTTP protocol (OWASP A02: Cryptographic Failures) - Data is sent in plain text, making it easy for hackers to intercept passwords.");
    }

    if (suspiciousTLDs.some(tld => domain.endsWith(tld))) {
        score += 35;
        findings.push("Suspicious Top-Level Domain (OWASP A08: Software Integrity) - Scammers use cheap, unregulated domains (like .xyz or .vip) to quickly set up fake sites.");
    }

    if (highRiskCloudHosts.some(host => domain.endsWith(host))) {
        score += 30;
        findings.push("Hosted on Free Cloud Tier (OWASP A05: Security Misconfig) - Attackers heavily abuse free hosts (like Render or Vercel) because they don't require identity verification.");
    }

    const parts = domain.split('.');
    if (domain.includes('-')) {
        score += 20;
        findings.push("Hyphenated domain (OWASP A08) - Scammers use hyphens (e.g., 'amazon-secure-login') to visually trick you into trusting the link.");
    }
    if (parts.length > 3 && !domain.startsWith('www.')) {
        score += 20;
        findings.push("Excessive subdomains (OWASP A08) - Attackers hide their real, malicious website behind a long, confusing URL path.");
    }

    const rootDomainName = parts.length > 2 && domain.startsWith('www.') ? parts[1] : parts[0];
    if (rootDomainName.length > 10) {
        const consonants = rootDomainName.match(/[bcdfghjklmnpqrstvwxyz]/gi) || [];
        const numbers = rootDomainName.match(/[0-9]/g) || [];
        const gibberishRatio = (consonants.length + numbers.length) / rootDomainName.length;
        
        if (gibberishRatio >= 0.85) {
            score += 45;
            findings.push("Randomly generated domain name (OWASP A08) - The URL looks like gibberish, which is a common trick used by automated botnets to avoid getting blocked.");
        }
    }

    const fullPath = urlObj.pathname.toLowerCase();
    let matches = 0;
    riskWords.forEach(word => {
        if (domain.toLowerCase().includes(word) || fullPath.includes(word)) matches++;
    });
    if (matches > 0) {
        score += 35;
        findings.push("High-risk keywords in URL (OWASP A04: Insecure Design) - Uses words like 'verify', 'secure', or 'login' to panic you into taking immediate action.");
    }

    const ipRegex = /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/;
    if (ipRegex.test(domain)) {
        score += 50;
        findings.push("Direct IP address used (OWASP A01: Broken Access Control) - Legitimate companies use brand names (like google.com), not raw server IP numbers.");
    }

    return {
        url: fullUrl,
        domain: domain,
        score: Math.min(score, 100), 
        findings: findings.length > 0 ? findings : [],
        risk: determineRiskLevel(score)
    };
}

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    
    if (request.action === "bypass_block") {
        bypassedUrls.add(request.url);
        sendResponse({ success: true });
        return true;
    }

    if (request.action === "get_domain_intel") {
        fetch(`http://ip-api.com/json/${request.domain}`)
            .then(res => res.json())
            .then(data => sendResponse({ success: true, data }))
            .catch(err => sendResponse({ success: false }));
        return true; 
    }

    if (request.action === "get_ssl_intel") {
        fetch(`https://networkcalc.com/api/security/certificate/${request.domain}`)
            .then(res => res.json())
            .then(data => sendResponse({ success: true, data }))
            .catch(err => sendResponse({ success: false }));
        return true; 
    }

    if (request.action === "scan_dom_threats") {
        if (sender.tab && sender.tab.url) {
            const currentDomain = new URL(sender.tab.url).hostname;
            if (isTrustedDomain(currentDomain) || bypassedUrls.has(sender.tab.url)) {
                sendResponse({ success: true });
                return true;
            }
        }

        if (sender.tab && tabSecurityStates[sender.tab.id]) {
            let currentState = tabSecurityStates[sender.tab.id];
            if (request.payload.findings.length > 0) {
                currentState.findings.push(...request.payload.findings);
                currentState.score = Math.min(100, currentState.score + request.payload.score);
                currentState.risk = determineRiskLevel(currentState.score);
                
                if (currentState.score > 10) {
                    triggerBlockPage(sender.tab.id, sender.tab.url, currentState.findings);
                }
            }
        }
        sendResponse({ success: true });
        return true; 
    }

    if (request.action === "sandbox_scan") {
        (async () => {
            try {
                const isUrl = request.text.startsWith('http') || request.text.includes('www.');
                if (isUrl) {
                    const urlStr = request.text.startsWith('http') ? request.text : `http://${request.text}`;
                    const urlObj = new URL(urlStr);
                    const localScan = analyzeUrlString(urlStr, urlObj.hostname, urlObj);
                    
                    try {
                        const response = await fetch(`${API_BASE_URL}/scan/url`, {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify(localScan)
                        });
                        const aiResult = await response.json();
                        const finalScore = calculateFinalRisk(localScan.score, aiResult.ai_score);
                        sendResponse({ success: true, isUrl: true, score: finalScore, risk: determineRiskLevel(finalScore), findings: localScan.findings.concat(aiResult.threats) });
                    } catch (e) {
                        sendResponse({ success: true, isUrl: true, score: localScan.score, risk: localScan.risk, findings: localScan.findings });
                    }
                } else {
                    // --- NEW: Local NLP Text Scan ---
                    const localTextScan = analyzeEmailText(request.text);
                    
                    try {
                        const response = await fetch(`${API_BASE_URL}/scan/email`, {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ email_text: request.text })
                        });
                        const aiResult = await response.json();
                        
                        // Merge local findings with AI if available
                        let finalScore = calculateFinalRisk(localTextScan.score, (aiResult.risk === 'High' ? 90 : 10));
                        let finalFindings = localTextScan.findings;
                        if (aiResult.reason) finalFindings.push(`AI Analysis: ${aiResult.reason}`);

                        sendResponse({ success: true, isUrl: false, score: finalScore, risk: determineRiskLevel(finalScore), findings: finalFindings.length > 0 ? finalFindings : ["Clean text."] });
                    } catch (e) {
                        // AI offline? Return the robust local NLP results!
                        sendResponse({ success: true, isUrl: false, score: localTextScan.score, risk: localTextScan.risk, findings: localTextScan.findings.length > 0 ? localTextScan.findings : ["No threat indicators found locally. (AI offline)"] });
                    }
                }
            } catch (error) {
                sendResponse({ success: false, error: "Scan failed." });
            }
        })();
        return true; 
    }
    
    if (request.action === "get_tab_result") {
        const result = tabSecurityStates[request.tabId];
        sendResponse({ result: result || null });
        return true;
    }

    if (request.action === "get_history") {
        chrome.storage.local.get(['scanHistory'], (result) => {
            sendResponse({ history: result.scanHistory || [] });
        });
        return true;
    }
});

chrome.tabs.onRemoved.addListener((tabId) => {
    delete tabSecurityStates[tabId];
});

function triggerBlockPage(tabId, targetUrl, findings) {
    const reasons = encodeURIComponent(JSON.stringify(findings));
    const target = encodeURIComponent(targetUrl);
    chrome.tabs.update(tabId, { 
        url: chrome.runtime.getURL(`blocked/blocked.html?target=${target}&reasons=${reasons}`) 
    });
}

function calculateFinalRisk(localScore, aiScore) {
    return Math.min(100, Math.round((localScore * 0.6) + (aiScore * 0.4)));
}

function determineRiskLevel(score) {
    if (score <= 10) return "SAFE"; 
    if (score < 40) return "ELEVATED";
    if (score < 80) return "HIGH";
    return "CRITICAL";
}

function logToHistory(record) {
    chrome.storage.local.get(['scanHistory'], (result) => {
        let history = result.scanHistory || [];
        history.unshift(record);
        if (history.length > 100) history.pop(); 
        chrome.storage.local.set({ scanHistory: history });
    });
}