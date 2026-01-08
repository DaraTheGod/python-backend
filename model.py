import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier
from features import ML_FEATURES

# Load and train basic ML model
df = pd.read_csv("train_data.csv")
X = df[ML_FEATURES]
y = df["label"]

model = GradientBoostingClassifier(
    n_estimators=300,
    learning_rate=0.05,
    max_depth=3
)
model.fit(X, y)

def predict_with_explanation(features: dict):
    if features is None:
        return {
            "risk": "HIGH",
            "score": 95,
            "reasons": ["Site is unreachable or blocked", "Could not verify server identity"]
        }

    # 1. Base ML Prediction
    ml_input_dict = {k: features[k] for k in ML_FEATURES}
    X_input = pd.DataFrame([ml_input_dict])
    prob = model.predict_proba(X_input)[0][1]
    score = int(prob * 100) 

    reasons = []

    # --- DETAILED ANALYSIS REPORT ---

    # 1. Trust & Identity
    if features.get("is_trusted", 0) == 1:
        score = 0 # Force safe
        reasons.append("✅ Verified as a Top-Tier Trusted Domain (Official Whitelist).")
    else:
        if features["having_ip"] == 1:
            reasons.append("❌ Host is an IP address (Highly Suspicious).")
        if features["prefix_suffix"] == 1:
             reasons.append("⚠️ Domain uses hyphenation (often used in phishing to mimic brands).")
        if features["subdomain_count"] > 3:
            reasons.append(f"⚠️ High number of subdomains detected ({features['subdomain_count']}).")
        else:
            reasons.append("✅ Domain structure appears clean and standard.")

    # 2. Connection Security
    if features["https"] == 1:
        reasons.append("✅ Connection is secured with valid HTTPS encryption.")
    else:
        score += 25
        reasons.append("❌ Connection is INSECURE (HTTP only). Data is vulnerable to interception.")

    # 3. Content Safety
    if features["suspicious_js"] == 1:
        score += 30
        reasons.append("❌ Obfuscated or suspicious JavaScript code detected.")
    else:
        reasons.append("✅ No malicious scripts or obfuscated code found.")

    if features["iframe"] == 1:
        # Iframes are common, but worth noting
        reasons.append("ℹ️ Page contains iFrames (hidden content containers).")
    
    # 4. Form & Data Security
    if features["has_login_form"] == 1:
        if features["https"] == 0:
            score += 50
            reasons.append("⛔ CRITICAL: Login form detected on an insecure connection.")
        else:
             reasons.append("ℹ️ Login form detected, but secured with HTTPS.")

    # 5. Link Profile
    if features["shortened_url"] == 1:
        score += 15
        reasons.append("⚠️ Uses a URL shortener (hides true destination).")
    
    if features["external_links_percent"] < 5 and features["url_length"] > 50 and features.get("is_trusted", 0) == 0:
         score += 10
         reasons.append("⚠️ Abnormal link profile: Page has very few external links.")
    
    # 6. URL Structure
    if features["has_at"] == 1:
        reasons.append("❌ URL contains '@' symbol (often used to trick browsers).")
    
    if features["url_length"] > 75:
        reasons.append("⚠️ URL is unusually long and complex.")

    # --- Final Scoring Logic ---
    if features.get("is_trusted", 0) == 1:
        score = 5 # Keep it very low for trusted sites

    score = min(score, 100)
    score = max(score, 0)

    if score > 75:
        risk = "HIGH"
    elif score > 45:
        risk = "MEDIUM"
    else:
        risk = "SAFE"

    return {
        "risk": risk,
        "score": score,
        "reasons": reasons
    }
