import requests

def analyze_headers(url):
    """
    Analyzes the HTTP security headers of a given URL and returns a summary.
    """
    print(f"  -> Analyzing security headers for: {url}")
    
    # Headers to check for. Case-insensitive matching is handled by requests library.
    important_headers = [
        'Strict-Transport-Security',
        'Content-Security-Policy',
        'X-Content-Type-Options',
        'X-Frame-Options',
        'Referrer-Policy',
        'Permissions-Policy'
    ]

    findings = {
        'missing': [],
        'present': {}
    }

    try:
        response = requests.get(url, timeout=5, allow_redirects=True)
        # The headers dictionary from `requests` is case-insensitive.
        response_headers = response.headers

        for header in important_headers:
            if header in response_headers:
                findings['present'][header] = response_headers[header]
            else:
                findings['missing'].append(header)
        
        if findings['missing']:
            missing_list = ", ".join(findings['missing'])
            print(f"    [!] Missing Security Headers: {missing_list}")

    except requests.RequestException as e:
        print(f"    [!] Could not fetch headers for {url}: {e}")
        return None # Indicate that the scan could not be completed

    return findings
