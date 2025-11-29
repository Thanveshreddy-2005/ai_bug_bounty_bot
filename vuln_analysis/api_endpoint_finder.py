import requests
import re
from bs4 import BeautifulSoup
from urllib.parse import urljoin
import concurrent.futures

def find_api_endpoints(url):
    """
    Finds potential API endpoints by scraping JavaScript files linked from a URL.
    """
    print(f"  -> Searching for API endpoints in JavaScript files on: {url}")
    endpoints = set()
    
    try:
        # 1. Get the main page content to find script tags
        main_page_res = requests.get(url, timeout=5, allow_redirects=True)
        main_page_res.raise_for_status() # Ensure we have a successful response
        soup = BeautifulSoup(main_page_res.text, 'html.parser')
        
        # 2. Find all script tags with a 'src' attribute
        script_tags = soup.find_all('script', src=True)
        # Resolve relative URLs to absolute URLs
        script_urls = {urljoin(url, tag['src']) for tag in script_tags}

        # Regex to find common API path patterns. This now only captures the path itself.
        endpoint_regex = re.compile(r"""["']((?:/api/|/v[1-9]/|/graphql|/users|/auth|/payment|/cart)[^"']*)["']""")
        
        def scan_script(script_url):
            """Fetches a script and scans it for endpoints."""
            try:
                script_res = requests.get(script_url, timeout=5)
                script_res.raise_for_status()
                # findall will return a list of the captured group (the path)
                return endpoint_regex.findall(script_res.text)
            except requests.RequestException:
                return [] # Ignore scripts that fail to download

        # 3. Scan each unique script file concurrently
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            future_to_script = {executor.submit(scan_script, s_url): s_url for s_url in script_urls}
            for future in concurrent.futures.as_completed(future_to_script):
                matches = future.result()
                for match in matches:
                    # The match is already the clean path, no stripping needed.
                    endpoints.add(match)
    
    except requests.RequestException as e:
        print(f"    [!] Could not fetch page content for {url}: {e}")
        return []

    if endpoints:
        print(f"    [+] Found {len(endpoints)} potential API endpoints.")
    
    return sorted(list(endpoints))