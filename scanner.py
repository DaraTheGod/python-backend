import re
import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin
import tldextract
from features import ML_FEATURES, EXTRA_FEATURES

# Whitelist of trusted domains to skip deep heuristic checks
TRUSTED_DOMAINS = [
    "google.com", "www.google.com",
    "facebook.com", "www.facebook.com",
    "twitter.com", "x.com",
    "instagram.com", "linkedin.com",
    "github.com", "microsoft.com",
    "apple.com", "amazon.com",
    "youtube.com", "netflix.com"
]

def get_external_links_percent(soup, domain):
    links = soup.find_all('a', href=True)
    if not links:
        return 0
    external_count = 0
    total_links = 0
    
    for link in links:
        href = link['href']
        if not href or href.startswith('#') or href.startswith('javascript:') or href.startswith('mailto:'):
            continue
            
        total_links += 1
        parsed_href = urlparse(href)
        if parsed_href.netloc and domain not in parsed_href.netloc:
            external_count += 1
            
    if total_links == 0:
        return 0
    return (external_count / total_links) * 100

def has_suspicious_js(soup):
    scripts = soup.find_all('script')
    for script in scripts:
        if script.string:
            content = script.string.lower()
            # Removed 'document.write' as it's common in legacy/ads
            if "eval(" in content or "unescape(" in content: 
                return 1
    return 0

def has_login_form(soup):
    forms = soup.find_all('form')
    for form in forms:
        if form.find('input', {'type': 'password'}):
            return 1
        # Check action URL for keywords
        action = form.get('action', '').lower()
        if 'login' in action or 'signin' in action:
            return 1
    return 0

def is_shortened_url(url):
    shorteners = ["bit.ly", "goo.gl", "tinyurl.com", "t.co", "is.gd", "buff.ly", "ow.ly"]
    domain = urlparse(url).netloc
    return int(any(s in domain for s in shorteners))

def scan_website(url: str):
    features = {}
    
    if not url.startswith("http"):
        url = "http://" + url

    try:
        response = requests.get(url, timeout=5, headers={"User-Agent": "Mozilla/5.0"})
        soup = BeautifulSoup(response.text, "html.parser")
        final_url = response.url 
    except:
        return None

    parsed = urlparse(final_url)
    domain = parsed.netloc

    # Check Whitelist
    is_trusted = any(td in domain for td in TRUSTED_DOMAINS)
    features["is_trusted"] = int(is_trusted)

    # --- ML Features ---
    features["having_ip"] = int(bool(re.match(r"\d+\.\d+\.\d+\.\d+", domain)))
    features["url_length"] = len(final_url)
    features["has_at"] = int("@" in final_url)
    features["double_slash"] = int("//" in final_url[8:])
    features["prefix_suffix"] = int("-" in domain)
    features["subdomain_count"] = domain.count(".")
    features["https"] = int(parsed.scheme == "https")
    features["iframe"] = int(len(soup.find_all("iframe")) > 0)
    
    # --- Extra Features ---
    features["has_form"] = int(len(soup.find_all("form")) > 0)
    features["suspicious_js"] = has_suspicious_js(soup)
    features["shortened_url"] = is_shortened_url(final_url)
    features["external_links_percent"] = get_external_links_percent(soup, domain)
    features["has_login_form"] = has_login_form(soup)

    return features
