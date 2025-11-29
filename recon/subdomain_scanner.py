import requests
import concurrent.futures

def find_subdomains(domain):
    """
    Finds active subdomains for a given domain using a common wordlist.
    """
    print("[*] Starting subdomain enumeration...")
    found_subdomains = []
    
    # A small, common wordlist to start. This will be expanded later.
    subdomain_list = [
        "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2", "admin",
        "panel", "cpanel", "whm", "webdisk", "autodiscover", "autoconfig", "msoid", "sip",
        "lyncdiscover", "enterpriseenrollment", "enterpriseregistration", "api", "blog",
        "dev", "test", "staging", "prod", "support", "shop", "status", "cdn", "portal",
        "vpn", "mfa", "sso", "auth", "login", "account", "accounts", "secure"
    ]

    def check_subdomain(subdomain):
        url = f"https://{subdomain}.{domain}"
        try:
            # We use HEAD request for efficiency as we only need status code
            response = requests.head(url, timeout=3, allow_redirects=True)
            if response.status_code < 400:
                return url
        except requests.ConnectionError:
            pass # Subdomain does not resolve or is not reachable
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        future_to_url = {executor.submit(check_subdomain, sub): sub for sub in subdomain_list}
        for future in concurrent.futures.as_completed(future_to_url):
            result = future.result()
            if result:
                print(f"[+] Found Active Subdomain: {result}")
                found_subdomains.append(result)
    
    if not found_subdomains:
        print("[-] No active subdomains found from the common list.")
    
    return found_subdomains
