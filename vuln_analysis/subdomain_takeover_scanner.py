import dns.resolver
import requests
from urllib.parse import urlparse

# List of fingerprints for services vulnerable to subdomain takeover.
# Format: (service_domain, fingerprint_text)
TAKEOVER_FINGERPRINTS = [
    ('unbouncepages.com', 'The requested URL was not found on this server.'),
    ('github.io', 'There isn\'t a GitHub Pages site here.'),
    ('herokuapp.com', 'No such app'),
    ('herokudns.com', 'No such app'),
    ('surge.sh', 'project not found'),
    ('bitbucket.io', 'Repository not found'),
    ('smugmug.com', '404 Not Found'),
    ('squarespace.com', 'No Such Account'),
    ('fastly.net', 'Fastly error: unknown domain'),
    ('pantheon.io', 'The gods are wise, but do not know of the site which you seek.'),
    ('fly.io', '404 Not Found'),
]

def check_subdomain_takeover(url):
    """
    Checks a subdomain for potential takeover vulnerabilities.
    """
    hostname = urlparse(url).hostname
    if not hostname:
        return None

    print(f"  -> Checking for takeover vulnerability on: {hostname}")
    
    try:
        # 1. Resolve CNAME record
        answers = dns.resolver.resolve(hostname, 'CNAME')
        if not answers:
            return None
        
        cname = str(answers[0].target).rstrip('.')
        
        # 2. Check if the CNAME matches a vulnerable service
        for service_domain, fingerprint in TAKEOVER_FINGERPRINTS:
            if service_domain in cname:
                # 3. If it matches, make an HTTP request to check the page content for the fingerprint
                try:
                    response = requests.get(url, timeout=5)
                    if fingerprint in response.text:
                        vulnerability_info = {
                            'cname': cname,
                            'fingerprint': fingerprint,
                            'service': service_domain
                        }
                        print(f"    [!!!] Potential Subdomain Takeover Found on {hostname}!")
                        return vulnerability_info
                except requests.RequestException:
                    # If the site doesn't resolve via HTTP, it's not vulnerable in this way
                    continue
    
    except dns.resolver.NoAnswer:
        # No CNAME record found, which is normal.
        pass
    except dns.resolver.NXDOMAIN:
        # Domain does not exist.
        pass
    except Exception as e:
        print(f"    [!] An error occurred during takeover check for {hostname}: {e}")

    return None
