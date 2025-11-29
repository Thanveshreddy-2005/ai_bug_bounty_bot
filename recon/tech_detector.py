import requests
import re

def detect_tech(url):
    """
    Detects web technologies using a custom-built set of signatures in headers,
    content, and cookies. This replaces the external webtech library for better stability.
    """
    print(f"  -> Analyzing technologies for: {url} (Custom Detector)")
    detected_techs = set()

    # This signature dictionary is easily extensible.
    signatures = {
        # Common Servers / Platforms
        'Nginx': [('header', 'Server', 'nginx')],
        'Apache': [('header', 'Server', 'Apache')],
        'IIS': [('header', 'Server', 'Microsoft-IIS')],
        'Cloudflare': [('header', 'Server', 'cloudflare')],
        'Varnish': [('header', 'X-Varnish', '.+')],
        
        # Programming Languages / Frameworks
        'PHP': [('header', 'X-Powered-By', 'PHP'), ('cookie', 'PHPSESSID', None)],
        'ASP.NET': [('header', 'X-Powered-By', 'ASP.NET'), ('cookie', 'ASPSESSIONID', None)],
        
        # CMS (Content Management Systems)
        'WordPress': [('content', 'wp-content', None), ('content', '<meta name="generator" content="WordPress', None)],
        'Joomla': [('content', '<meta name="generator" content="Joomla', None), ('content', '/media/com_joomlaupdate/', None)],
        'Drupal': [('content', '<meta name="Generator" content="Drupal', None), ('content', 'sites/default/files', None)],
        'Shopify': [('content', 'cdn.shopify.com', None)],

        # Frontend JavaScript Libraries
        'React': [('content', 'data-reactroot', None), ('content', 'react-dom', None)],
        'Vue.js': [('content', 'data-v-', None)],
        'jQuery': [('content', 'jquery.js', None), ('content', 'jquery.min.js', None)],
        'Angular': [('content', 'ng-app', None), ('content', 'ng-version', None)],
        
        # Analytics and Others
        'Google Analytics': [('content', 'google-analytics.com/analytics.js', None)],
        'Yoast SEO': [('content', 'Yoast SEO plugin', None)], # Common WordPress plugin
    }

    try:
        response = requests.get(url, timeout=5, allow_redirects=True)
        headers = response.headers
        content = response.text
        cookies = response.cookies.get_dict()

        for tech, checks in signatures.items():
            if tech in detected_techs:
                continue  # Skip if already found

            for check_type, value, location in checks:
                if check_type == 'header':
                    if location in headers and re.search(value, headers[location], re.IGNORECASE):
                        detected_techs.add(tech)
                        break # Move to next technology
                
                elif check_type == 'content':
                    if re.search(value, content, re.IGNORECASE):
                        detected_techs.add(tech)
                        break # Move to next technology

                elif check_type == 'cookie':
                    if any(re.search(value, cookie_name, re.IGNORECASE) for cookie_name in cookies.keys()):
                        detected_techs.add(tech)
                        break # Move to next technology

    except requests.RequestException as e:
        print(f"    [!] Could not fetch content for {url} to analyze technologies: {e}")
        return []

    if detected_techs:
        tech_list = ", ".join(sorted(list(detected_techs)))
        print(f"    [+] Technologies found: {tech_list}")
    
    return sorted(list(detected_techs))