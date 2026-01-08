import tldextract
import joblib
import os
from train_model import get_ml_score 

TRUSTED_ROOTS = {
    'google', 'facebook', 'twitter', 'instagram', 'linkedin', 
    'github', 'apple', 'microsoft', 'amazon', 'netflix', 'paypal',
    'dropbox', 'adobe', 'wordpress', 'wikipedia', 'stackoverflow'
}

def analyze_risk(features: dict):
    score = 0
    reasons = []
    
    url_str = features.get('url', '').lower()
    ext = tldextract.extract(url_str)
    domain_root = ext.domain
    
    # --- LEVEL 0: IMMUNITY ---
    if domain_root in TRUSTED_ROOTS and ext.suffix in ['com', 'org', 'net', 'io']:
        return {
            "risk": "SAFE",
            "score": 1,
            "reasons": ["✅ Verified Trusted Entity (Official Domain)."]
        }

    # --- LEVEL 1: AI / ML PREDICTION ---
    ai_risk_score = get_ml_score(features)
    
    if ai_risk_score > 70:
        score += ai_risk_score
        reasons.append(f"🤖 AI Analysis detected High Risk patterns ({ai_risk_score}% confidence).")
    elif ai_risk_score > 40:
        score += ai_risk_score
        reasons.append(f"🤖 AI Analysis detected Suspicious patterns ({ai_risk_score}% confidence).")
    
    # --- LEVEL 2: DETERMINISTIC HEURISTICS ---
    
    if features['is_online'] == 0:
        reasons.append("⚠️ Website did not respond. Analysis limited to URL forensics.")
        
    if features['having_ip'] == 1:
        score = 100 
        reasons.append("⛔ CRITICAL: Website is hosted on a raw IP address.")
        
    if features['is_https'] == 0:
        if features['has_sensitive_form'] == 1:
            score = 100
            reasons.append("⛔ FATAL: Login/Payment form on insecure (HTTP) connection.")
        else:
            score = max(score, 60)
            reasons.append("❌ Insecure Connection (No HTTPS).")

    if features['brand_in_subdomain'] == 1 and domain_root not in TRUSTED_ROOTS:
        score = max(score, 85)
        reasons.append(f"⛔ Phishing Detected: Subdomain impersonates a known brand.")

    # --- LEVEL 3: CONTENT DEEP DIVE ---
    
    if features.get('title_mismatch', 0) == 1:
        score = max(score, 90)
        reasons.append("⛔ Phishing Detected: Page Title mimics a major brand not owned by this domain.")
        
    if features.get('has_hidden_content', 0) == 1:
        score += 20
        reasons.append("⚠️ Suspicious hidden elements detected (possible cloaking).")

    if features['has_obfuscation'] == 1:
        score = max(score, 75)
        reasons.append("❌ Malicious/Obfuscated JavaScript detected.")
        
    score = min(score, 100)
    score = max(score, 0)
    
    if score < 10 and features['is_online'] == 1:
        reasons.append("✅ No significant threats detected.")
    
    if score >= 75:
        risk = "HIGH"
    elif score >= 45:
        risk = "MEDIUM"
    else:
        risk = "SAFE"
        
    return {
        "risk": risk,
        "score": score,
        "reasons": reasons
    }

def predict_with_explanation(features: dict):
    if not features:
        return {"risk": "UNKNOWN", "score": 0, "reasons": ["❌ Error: No features."]}
    return analyze_risk(features)
