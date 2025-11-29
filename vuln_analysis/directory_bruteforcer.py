import requests
import concurrent.futures

def find_directories(url):
    """
    Searches for common directories and files on a web server.
    """
    print(f"  -> Searching for common directories/files on: {url}")
    found_paths = []
    
    # A small, common wordlist. This can be expanded or made configurable later.
    wordlist = [
        "admin", "login", "dashboard", "test", "dev", "backup", "api", "v1", "v2",
        "robots.txt", "sitemap.xml", ".git", ".env", ".htaccess", "config", "conf",
        "wp-admin", "wp-login.php", "administrator", "panel", "uploads", "assets",
        "static", "app", "old", "prod", "staging", "production", "development"
    ]

    def check_path(path):
        """
        Sends a HEAD request to a constructed URL path and checks the status.
        """
        # Ensure we are joining the URL and path correctly
        target_url = f"{url.rstrip('/')}/{path}"
        try:
            # Use HEAD for efficiency, don't follow redirects to see the original status
            response = requests.head(target_url, timeout=3, allow_redirects=False)
            
            # 2xx, 3xx, and 403 are all "interesting" because they imply the resource exists.
            if response.status_code < 404:
                return (target_url, response.status_code)
        except requests.RequestException:
            # Ignore connection errors, timeouts, etc.
            pass
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        future_to_path = {executor.submit(check_path, path): path for path in wordlist}
        for future in concurrent.futures.as_completed(future_to_path):
            result = future.result()
            if result:
                found_url, status_code = result
                print(f"    [+] Path Found: {found_url} (Status: {status_code})")
                found_paths.append(result)
    
    return found_paths
