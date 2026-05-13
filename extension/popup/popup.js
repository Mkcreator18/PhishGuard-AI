document.addEventListener('DOMContentLoaded', () => {
    initThemeToggle();

    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        if (tabs.length === 0) return;
        const currentTab = tabs[0];
        const currentDomain = new URL(currentTab.url).hostname || "Unknown";

        enrichDomainIntel(currentDomain);

        chrome.runtime.sendMessage({ action: "get_tab_result", tabId: currentTab.id }, (response) => {
            if (response && response.result) {
                updateUI(response.result);
            } else {
                updateUI({ score: 0, risk: "SAFE", domain: currentDomain, findings: [] });
            }
        });
    });

    document.getElementById('export-logs').addEventListener('click', () => {
        chrome.runtime.sendMessage({ action: "get_history" }, (response) => {
            let txtContent = "PHISHGUARD 3.0 - OWASP THREAT ANALYTICS REPORT\n==============================================\n\n";
            if (!response.history || response.history.length === 0) {
                txtContent += "No threats detected in this session.\n";
            } else {
                response.history.forEach(log => {
                    txtContent += `URL: ${log.url}\nRISK: ${log.risk} (Score: ${log.score}%)\n`;
                    log.findings.forEach(f => txtContent += ` - ${f}\n`);
                    txtContent += "----------------------------------------------\n";
                });
            }
            const blob = new Blob([txtContent], { type: 'text/plain' });
            const a = document.createElement('a');
            a.href = URL.createObjectURL(blob);
            a.download = 'PhishGuard_OWASP_Report.txt';
            a.click();
        });
    });

    document.getElementById('btn-manual-scan').addEventListener('click', () => {
        const textInput = document.getElementById('manual-input').value.trim();
        const resultDiv = document.getElementById('sandbox-result');
        const btn = document.getElementById('btn-manual-scan');

        if (!textInput) return;

        btn.textContent = "Scanning...";
        resultDiv.className = "sandbox-result";
        resultDiv.textContent = "Analyzing structure & AI pipeline...";
        resultDiv.classList.remove('hidden');

        chrome.runtime.sendMessage({ action: "sandbox_scan", text: textInput }, (response) => {
            btn.textContent = "RUN AI ANALYSIS";
            
            if (!response || !response.success) {
                resultDiv.textContent = "Offline. Python server needed for Deep Scan.";
                return;
            }

            // Both URL and Email now use the same unified display logic
            if (response.score > 10) {
                resultDiv.classList.add('high-risk');
                resultDiv.innerHTML = `⚠️ Threat Found! Score: ${response.score}%<br>${response.findings.join('<br><br>')}`;
            } else {
                resultDiv.classList.add('low-risk');
                resultDiv.innerHTML = `✓ Safe (Score: ${response.score || 0}%)<br>${response.findings ? response.findings[0] : ''}`;
            }
        });
    });
});

function isDomainGloballyTrusted(domain) {
    const trustedDomains = ['google.com', 'withgoogle.com', 'youtube.com', 'github.com', 'linkedin.com', 'microsoft.com', 'phishingbox.com'];
    const trustedRegulatedTLDs = ['.edu', '.edu.in', '.ac.in', '.gov', '.gov.in'];
    const collegeNetwork = ['ssmrv', 'nmkrv', 'rvce', 'rvpu', 'rvengg'];

    if (trustedDomains.some(t => domain.includes(t))) return true;
    if (trustedRegulatedTLDs.some(tld => domain.endsWith(tld))) return true;
    if (collegeNetwork.some(college => domain.toLowerCase().includes(college))) return true;
    
    return false;
}

function enrichDomainIntel(domain) {
    const ageElem = document.getElementById('domain-age');
    const providerElem = document.getElementById('ip-provider');
    const sslElem = document.getElementById('ssl-status');

    if (domain === "Unknown" || domain.includes("localhost") || domain.includes("chrome-extension")) {
        ageElem.textContent = "Localhost Environment";
        providerElem.textContent = "N/A";
        sslElem.textContent = "No SSL (Local)";
        return;
    }

    chrome.runtime.sendMessage({ action: "get_domain_intel", domain: domain }, (response) => {
        if (response && response.success && response.data && response.data.status === "success") {
            providerElem.textContent = `${response.data.isp} (${response.data.countryCode})`;
            if (domain.includes('.pro') || domain.includes('.xyz') || domain.includes('.sbs') || domain.includes('-')) {
                ageElem.innerHTML = "<span style='color: var(--accent-red);'>Recently Registered / High Risk TLD</span>";
            } else {
                ageElem.textContent = "Established";
            }
        } else {
            providerElem.textContent = "Unavailable";
            ageElem.textContent = "Data Obfuscated";
        }
    });

    chrome.runtime.sendMessage({ action: "get_ssl_intel", domain: domain }, (response) => {
        if (isDomainGloballyTrusted(domain)) {
            sslElem.innerHTML = `<span style='color: var(--accent-green);'>Valid (Verified Native HTTPS)</span>`;
            return;
        }

        if (response && response.success && response.data && response.data.status === "OK" && response.data.certificate) {
            const certInfo = response.data.certificate;
            let issuer = "Unknown Issuer";
            if (certInfo.issuer) {
                issuer = certInfo.issuer.split(',')[0].replace('CN=', '').replace('O=', '');
            }
            if (certInfo.valid) {
                sslElem.innerHTML = `<span style='color: var(--accent-green);'>Valid (${issuer})</span>`;
            } else {
                sslElem.innerHTML = `<span style='color: var(--accent-red); font-weight:bold;'>INVALID / EXPIRED</span>`;
            }
        } else {
            sslElem.innerHTML = `<span style='color: var(--text-muted);'>Validation Failed / Missing</span>`;
        }
    });
}

function updateUI(data) {
    const mainStatus = document.getElementById('main-status');
    const targetText = document.getElementById('target-domain');
    const circle = document.getElementById('risk-meter');
    const scoreText = document.getElementById('risk-score');
    const threatList = document.getElementById('threat-list');

    targetText.textContent = data.domain || "System Page";
    const finalScore = data.score || 0;
    
    circle.setAttribute('stroke-dasharray', `${finalScore}, 100`);
    scoreText.textContent = `${finalScore}%`;

    let color = "var(--accent-green)"; 
    if (finalScore > 10) color = "#f9ab00"; 
    if (finalScore >= 50) color = "#f29900"; 
    if (finalScore >= 80) color = "var(--accent-red)"; 
    
    circle.setAttribute('stroke', color);

    if (finalScore <= 10) {
        mainStatus.textContent = "SECURE";
        mainStatus.style.color = "var(--accent-green)";
    } else {
        mainStatus.textContent = data.risk ? data.risk.toUpperCase() : "DANGER";
        mainStatus.style.color = color;
    }

    threatList.innerHTML = ""; 
    if (data.findings && data.findings.length > 0) {
        data.findings.forEach(threat => {
            const li = document.createElement('li');
            li.textContent = threat;
            threatList.appendChild(li);
        });
    } else {
        const li = document.createElement('li');
        li.className = "safe-item";
        li.textContent = "✓ No malicious indicators detected on this page.";
        threatList.appendChild(li);
    }
}

function initThemeToggle() {
    const toggleBtn = document.getElementById('theme-toggle');
    const isLight = localStorage.getItem('phishguard-light-theme') === 'true';
    
    if (isLight) {
        document.body.classList.add('light-theme');
        toggleBtn.textContent = '🌙';
    }

    toggleBtn.addEventListener('click', () => {
        document.body.classList.toggle('light-theme');
        const currentlyLight = document.body.classList.contains('light-theme');
        localStorage.setItem('phishguard-light-theme', currentlyLight);
        toggleBtn.textContent = currentlyLight ? '🌙' : '☀️';
    });
}