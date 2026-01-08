import pandas as pd
import random
import os

# Define absolute path to ensure we write to the correct location
OUTPUT_PATH = r"d:/e-commerce/website-ai-scanner/backend/train_data.csv"

def generate_entry(label):
    # Label 1 = Phishing, 0 = Legitimate
    
    if label == 1:
        # Generate Phishing Feature Set
        having_ip = 1 if random.random() < 0.3 else 0  # 30% chance of IP usage
        url_length = random.randint(50, 150)           # Long URLs
        has_at = 1 if random.random() < 0.4 else 0     # @ symbol usage
        double_slash = 1 if random.random() < 0.3 else 0 
        prefix_suffix = 1 if random.random() < 0.6 else 0 # hyphen in domain
        subdomain_count = random.randint(2, 5)         # Many subdomains
        https = 0 if random.random() < 0.8 else 1      # Mostly HTTP
        iframe = 1 if random.random() < 0.5 else 0     # Hidden iframes
    else:
        # Generate Legitimate Feature Set
        having_ip = 0 # Never use IP for trusted sites usually
        url_length = random.randint(15, 60)            # Normal length
        has_at = 0
        double_slash = 0
        prefix_suffix = 1 if random.random() < 0.1 else 0 # Rarely have dashes
        subdomain_count = random.randint(1, 2)         # Standard www. or none
        https = 1                                      # Always HTTPS for big sites
        iframe = 0                                     # Rarely use suspicious iframes
        
    return {
        "having_ip": having_ip,
        "url_length": url_length,
        "has_at": has_at,
        "double_slash": double_slash,
        "prefix_suffix": prefix_suffix,
        "subdomain_count": subdomain_count,
        "https": https,
        "iframe": iframe,
        "label": label
    }

data = []
# Generate 500 phishing examples and 500 legitimate examples for a better dataset
for _ in range(500):
    data.append(generate_entry(1))
    data.append(generate_entry(0))

df = pd.DataFrame(data)
df.to_csv(OUTPUT_PATH, index=False)
print(f"Successfully generated synthetic dataset with {len(df)} samples at {OUTPUT_PATH}")
