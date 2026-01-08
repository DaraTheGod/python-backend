import pandas as pd
import random
import os

OUTPUT_PATH = r"d:/e-commerce/website-ai-scanner/backend/train_data.csv"

def generate_entry(label):
    if label == 1:
        # High Risk Phishing Profile
        having_ip = 1 if random.random() < 0.4 else 0
        url_length = random.randint(55, 180) 
        has_at = 1 if random.random() < 0.3 else 0
        double_slash = 1 if random.random() < 0.2 else 0
        prefix_suffix = 1 if random.random() < 0.7 else 0 
        subdomain_count = random.randint(3, 10) 
        https = 0 if random.random() < 0.6 else 1 
        iframe = 1 if random.random() < 0.6 else 0
        
        # New advanced features simulation
        suspicious_tld = 1 if random.random() < 0.5 else 0
        brand_in_subdomain = 1 if random.random() < 0.3 else 0
        
    else:
        # Safe Profile
        having_ip = 0
        url_length = random.randint(15, 65)
        has_at = 0
        double_slash = 0
        prefix_suffix = 1 if random.random() < 0.05 else 0 
        subdomain_count = random.randint(1, 2)
        https = 1 
        iframe = 0 if random.random() < 0.9 else 1
        
        suspicious_tld = 0
        brand_in_subdomain = 0
        
    return {
        "having_ip": having_ip,
        "url_length": url_length,
        "has_at": has_at,
        "double_slash": double_slash,
        "prefix_suffix": prefix_suffix,
        "subdomain_count": subdomain_count,
        "https": https,
        "iframe": iframe,
        "suspicious_tld": suspicious_tld, 
        "brand_in_subdomain": brand_in_subdomain,
        "label": label
    }

data = []
# Generate massive dataset for higher accuracy
for _ in range(2500):
    data.append(generate_entry(1))
    data.append(generate_entry(0))

df = pd.DataFrame(data)
df.to_csv(OUTPUT_PATH, index=False)
print(f"Generated {len(df)} samples.")
