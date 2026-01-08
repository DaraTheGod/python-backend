import re
import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse
import tldextract
import validators

SUSPICIOUS_TLDS = {'xyz', 'top', 'loan', 'win', 'club', 'vip', 'bd', 'cn', 'ru', 'gq', 'tk', 'ml', 'ga', 'cf'}

def get_link_reputation(soup, domain):
    if not soup: return 0
    links = soup.find_all('a', href=True)
    if not links: return 0
    
    total_links = 0
    external_links = 0
    
    for link in links:
        href = link.get('href', '').lower()
        if not href or href.startswith(('javascript:', '#', 'mailto:', 'tel:')):
            continue
            
        total_links += 1
        if domain not in href and href.startswith('http'):
            external_links += 1

    if total_links == 0: return 0
    return (external_links / total_links) * 100

def has_obfuscation(soup):
    if not soup: return 0
    scripts = soup.find_all('script')
    
    for script in scripts:
        content = script.string or script.get('src', '')
        content = str(content).lower()
        if len(re.findall(r'\\x[0-9a-fA-F]{2}', content)) > 10:
            return 1
        if any(x in content for x in ['eval(', 'unescape(', 'atob(']):
            return 1
    return 0

def analyze_form_risk(soup):
    if not soup: return 0
    forms = soup.find_all('form')
    
    for form in forms:
        if form.find('input', {'type': 'password'}):
            return 1
        inputs = form.find_all('input')
        for inp in inputs:
            name = inp.get('name', '').lower()
            if any(x in name for x in ['card', 'cvv', 'ssn', 'social', 'credit', 'bank']):
                return 1
    return 0

def has_hidden_content(soup):
    if not soup: return 0
    hidden_elements = soup.find_all(style=re.compile(r'display:\s*none|visibility:\s*hidden|opacity:\s*0|position:\s*absolute;\s*left:\s*-[0-9]+px'))
    if len(hidden_elements) > 2:
        return 1
    return 0

def check_title_match(soup, domain):
    if not soup or not soup.title: return 0
    title = soup.title.string.lower() if soup.title.string else ""
    known_brands = ['paypal', 'google', 'facebook', 'microsoft', 'apple', 'amazon', 'netflix']
    for brand in known_brands:
        if brand in title and brand not in domain:
            return 1 
    return 0

def is_short_url(url_data):
    shorteners = {"bit.ly", "goo.gl", "tinyurl.com", "t.co", "is.gd", "buff.ly", "ow.ly", "rebrand.ly"}
    return 1 if url_data.domain in shorteners else 0

def scan_website(url: str):
    # 1. Validation Logic
    # Strip spaces
    url = url.strip()
    
    # Basic input check
    if not url or " " in url: # URLs shouldn't have spaces
        return {"error": "Invalid URL format (contains spaces)."}

    # Normalize protocol
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url
        
    # Check if it looks like a domain using tldextract
    # "dara" -> suffix='' -> Reject
    # "google.com" -> suffix='com' -> accept
    # "localhost" -> accept exception
    try:
        ext = tldextract.extract(url)
        if not ext.suffix and ext.domain != 'localhost' and not re.match(r"\d+\.\d+\.\d+\.\d+", ext.domain):
            return {"error": "Please enter a valid website URL (e.g., example.com)."}
    except:
        return {"error": "Could not parse URL."}

    features = {
        "url": url,
        "is_online": 0,
        "status_code": 0,
        "having_ip": 0,
        "url_length": len(url),
        "has_at": 0,
        "double_slash": 0,
        "prefix_suffix": 0,
        "subdomain_count": 0,
        "is_https": 0,
        "iframe_count": 0,
        "has_sensitive_form": 0,
        "has_obfuscation": 0,
        "ext_link_percent": 0,
        "is_shortener": 0,
        "suspicious_tld": 0,
        "brand_in_subdomain": 0,
        "has_hidden_content": 0,
        "title_mismatch": 0
    }

    try:
        ext = tldextract.extract(url)
        parsed = urlparse(url)
        
        features["having_ip"] = 1 if re.match(r"\d+\.\d+\.\d+\.\d+", ext.domain) else 0
        features["has_at"] = 1 if "@" in url else 0
        features["double_slash"] = 1 if "//" in url[8:] else 0 
        features["prefix_suffix"] = 1 if ('-' in ext.domain or '_' in ext.domain) else 0
        subdomains = ext.subdomain.split('.') if ext.subdomain else []
        features["subdomain_count"] = len(subdomains)
        features["brand_in_subdomain"] = 1 if any(b in ext.subdomain for b in ['google', 'apple', 'paypal', 'facebook', 'microsoft', 'amazon']) else 0
        features["is_https"] = 1 if parsed.scheme == 'https' else 0
        features["suspicious_tld"] = 1 if ext.suffix in SUSPICIOUS_TLDS else 0
        features["is_shortener"] = is_short_url(ext)
        
    except Exception:
        pass

    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        }
        response = requests.get(url, timeout=4, headers=headers)
        features["status_code"] = response.status_code
        features["is_online"] = 1
        
        final_url = response.url
        if final_url != url:
            # Re-check protocol on final URL
            parsed_final = urlparse(final_url)
            features["is_https"] = 1 if parsed_final.scheme == 'https' else 0
            
        soup = BeautifulSoup(response.text, "html.parser")
        
        features["iframe_count"] = len(soup.find_all('iframe'))
        features["has_sensitive_form"] = analyze_form_risk(soup)
        features["has_obfuscation"] = has_obfuscation(soup)
        features["ext_link_percent"] = get_link_reputation(soup, ext.domain)
        features["has_hidden_content"] = has_hidden_content(soup)
        features["title_mismatch"] = check_title_match(soup, ext.domain)
        
    except Exception:
        features["is_online"] = 0

    return features
