import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score

# 1. Load Data
df = pd.read_csv("train_data.csv")

# 2. Define Features (Match what we generate)
FEATURES = [
    "having_ip", "url_length", "has_at", "double_slash", 
    "prefix_suffix", "subdomain_count", "https", "iframe",
    "suspicious_tld", "brand_in_subdomain"
]

X = df[FEATURES]
y = df["label"]

# 3. Train/Test Split
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# 4. Train a Stronger Model (RandomForest is better/more stable than GradientBoosting for this datum)
model = RandomForestClassifier(
    n_estimators=200, 
    max_depth=10, 
    random_state=42
)
model.fit(X_train, y_train)

# 5. Validate Accuracy
y_pred = model.predict(X_test)
acc = accuracy_score(y_test, y_pred)
print(f"Model Accuracy: {acc * 100:.2f}%")

# 6. Save Model
joblib.dump(model, "phishing_model.pkl")

def get_ml_score(features):
    """
    Returns probability (0-100) of being phishing.
    """
    # Create valid feature row, handling missing keys with 0 default
    input_data = []
    row = []
    for f in FEATURES:
        row.append(features.get(f, 0))
    input_data.append(row)
    
    # Predict
    prob = model.predict_proba(input_data)[0][1]
    return int(prob * 100)
