class PhishGuardDOMHeuristics {
    constructor() {
        this.findings = [];
        this.score = 0; 
        this.currentDomain = window.location.hostname;
    }

    analyze() {
        this.checkHiddenIframes();
        this.checkFormActionMismatch();
        
        return {
            score: this.score, 
            findings: this.findings
        };
    }

    addFinding(points, description) {
        if (!this.findings.includes(description)) {
            this.score += points;
            this.findings.push(description);
        }
    }

    checkHiddenIframes() {
        const iframes = document.querySelectorAll('iframe');
        let hiddenCount = 0;
        
        iframes.forEach(iframe => {
            const style = window.getComputedStyle(iframe);
            if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
                hiddenCount++;
            }
        });

        if (hiddenCount > 0) {
            this.addFinding(5, "Hidden invisible iframe detected (OWASP A01: Broken Access Control) - Often used by attackers to silently load malicious scripts or track you without your knowledge.");
        }
    }

    checkFormActionMismatch() {
        const forms = document.querySelectorAll('form');
        let mismatchFound = false;
        
        forms.forEach(form => {
            const action = form.getAttribute('action');
            if (action && action.startsWith('http')) {
                const formDomain = new URL(action).hostname;
                if (formDomain !== this.currentDomain) {
                    mismatchFound = true;
                }
            }
        });

        if (mismatchFound) {
            this.addFinding(5, "Cross-origin form submission (OWASP A03: Injection) - This page contains a login or data form that secretly sends your typed information to an entirely different, hidden server.");
        }
    }
}

class GmailScanner {
    static scanCurrentEmail() {
        const emailBodies = document.querySelectorAll('.a3s'); 
        if (emailBodies.length === 0) return;
        
        let fullText = "";
        emailBodies.forEach(body => fullText += body.innerText + "\n");
        
        if (fullText.length > 50) {
            if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
                chrome.runtime.sendMessage({
                    action: "sandbox_scan",
                    text: fullText
                }, response => {
                    if(response && response.success && response.risk === "High") {
                        console.warn(`PhishGuard Engine Alert: High-Risk Email Detected!`);
                    }
                });
            }
        }
    }
}

window.onload = () => {
    if (typeof chrome === 'undefined' || !chrome.runtime || !chrome.runtime.id) {
        return; 
    }
    
    if (window.location.href.includes(chrome.runtime.id)) return;

    if (window.location.hostname === 'mail.google.com') {
        setInterval(GmailScanner.scanCurrentEmail, 5000); 
    } else {
        const analyzer = new PhishGuardDOMHeuristics();
        const domPayload = analyzer.analyze();
        
        if (domPayload.findings.length > 0) {
            chrome.runtime.sendMessage({ action: "scan_dom_threats", payload: domPayload });
        }
    }
};