# app.py
from flask import Flask, request, jsonify
from flask_cors import CORS
from model import PhishingAIModel

app = Flask(__name__)
# Enable CORS for Chrome Extension communication
CORS(app, resources={r"/scan/*": {"origins": "*"}})

ai_model = PhishingAIModel()

@app.route('/scan/url', methods=['POST'])
def scan_url():
    """
    REST Endpoint for handling website heuristic payloads.
    Returns AI confidence score and additional intelligence.
    """
    data = request.json
    if not data or 'url' not in data:
        return jsonify({"error": "Invalid payload"}), 400

    url = data['url']
    domain = data.get('domain', '')
    
    # Simulate processing through AI model
    analysis = ai_model.predict_url_risk(url, domain)
    
    return jsonify({
        "status": "success",
        "ai_score": analysis['score'],
        "threats": analysis['detected_threats']
    }), 200

@app.route('/scan/email', methods=['POST'])
def scan_email():
    """
    REST Endpoint for analyzing Gmail extraction text for grammatical errors
    and typical phishing NLP indicators.
    """
    data = request.json
    if not data or 'email_text' not in data:
        return jsonify({"error": "Invalid payload"}), 400
        
    email_text = data['email_text']
    
    analysis = ai_model.predict_email_risk(email_text)
    
    return jsonify({
        "status": "success",
        "risk": analysis['risk_classification'],
        "reason": analysis['reason']
    }), 200

if __name__ == '__main__':
    # Run the server locally for extension testing
    app.run(host='127.0.0.1', port=5000, debug=True)