import socket
import concurrent.futures
from urllib.parse import urlparse

def scan_ports(url):
    """
    Scans a list of common ports for a given URL's hostname.
    """
    hostname = urlparse(url).hostname
    if not hostname:
        return []

    # First, try to resolve the hostname once. If it fails, don't bother scanning.
    try:
        socket.gethostbyname(hostname)
    except socket.gaierror:
        print(f"  -> [!] Could not resolve hostname: {hostname}. Skipping port scan.")
        return []

    print(f"  -> Scanning common ports for: {hostname}")
    open_ports = []
    
    # List of common TCP ports to check
    common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 3389, 5900, 8080, 8443]

    def check_port(port):
        """Checks a single port on the hostname."""
        try:
            # Use a 'with' statement for automatic socket closing
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(1)
                if sock.connect_ex((hostname, port)) == 0:
                    return port
        except socket.gaierror:
            # This is a safeguard, though the initial check should prevent this.
            pass
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        future_to_port = {executor.submit(check_port, port): port for port in common_ports}
        for future in concurrent.futures.as_completed(future_to_port):
            result = future.result()
            if result:
                print(f"    [!] Open Port Found: {hostname}:{result}")
                open_ports.append(result)
    
    return open_ports
