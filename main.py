import argparse
import sys
from recon.subdomain_scanner import find_subdomains
from recon.port_scanner import scan_ports
from recon.tech_detector import detect_tech
from vuln_analysis.header_scanner import analyze_headers
from vuln_analysis.directory_bruteforcer import find_directories
from vuln_analysis.api_endpoint_finder import find_api_endpoints
from vuln_analysis.subdomain_takeover_scanner import check_subdomain_takeover
from ai_analyzer import generate_ai_summary
from urllib.parse import urlparse

def print_banner():
    """Prints a cool ASCII art banner for the tool."""
    banner = r"""
    █████╗ ██╗██████╗ ██╗   ██╗ ██████╗ ██╗   ██╗████████╗
   ██╔══██╗██║╚════██╗██║   ██║██╔═══██╗██║   ██║╚══██╔══╝
   ███████║██║ █████╔╝██║   ██║██║   ██║██║   ██║   ██║   
   ██╔══██║██║ ╚═══██╗██║   ██║██║   ██║██║   ██║   ██║   
   ██║  ██║██║██████╔╝╚██████╔╝╚██████╔╝╚██████╔╝   ██║   
   ╚═╝  ╚═╝╚═╝╚═════╝  ╚═════╝  ╚═════╝  ╚═════╝    ╚═╝   
                AI-Powered Bug Bounty Bot
    """
    print(banner)

def main():
    """Main function to parse arguments and run scans."""
    print_banner()
    parser = argparse.ArgumentParser(description="A modular, AI-powered bug bounty bot.")
    
    # Main command for the domain
    parser.add_argument("-d", "--domain", help="The target domain to scan.", required=True)
    
    # Future modules will add their own arguments
    # parser.add_argument("--scan", choices=['recon', 'vuln'], default='recon', help="Type of scan to perform.")

    if len(sys.argv) == 1:
        parser.print_help(sys.stderr)
        sys.exit(1)
        
    args = parser.parse_args()
    
    print(f"[*] Initializing scan for target: {args.domain}\n")
    
    # --- Reconnaissance Phase ---
    subdomains = find_subdomains(args.domain)
    
    all_findings = {}
    if subdomains:
        print("\n[*] Starting detailed scan on found subdomains...")
        for sub_url in subdomains:
            hostname = urlparse(sub_url).hostname
            if not hostname:
                continue

            # Initialize findings for the host
            all_findings[hostname] = {}

            # 1. Check for Subdomain Takeover (High-Priority)
            takeover_vuln = check_subdomain_takeover(sub_url)
            all_findings[hostname]['takeover'] = takeover_vuln

            # 2. Scan for open ports
            open_ports = scan_ports(sub_url)
            all_findings[hostname]['open_ports'] = open_ports

            # 3. Perform web-related scans only if a web port is open
            if 80 in open_ports or 443 in open_ports:
                techs = detect_tech(sub_url)
                all_findings[hostname]['technologies'] = techs
                
                header_analysis = analyze_headers(sub_url)
                all_findings[hostname]['headers'] = header_analysis

                interesting_paths = find_directories(sub_url)
                all_findings[hostname]['paths'] = interesting_paths

                api_endpoints = find_api_endpoints(sub_url)
                all_findings[hostname]['endpoints'] = api_endpoints
            else:
                # Ensure keys exist even if web scans are skipped
                all_findings[hostname]['technologies'] = []
                all_findings[hostname]['headers'] = None
                all_findings[hostname]['paths'] = []
                all_findings[hostname]['endpoints'] = []
        
        print("\n[*] Full vulnerability scan complete.")

    print("\n" + "="*25 + " SCAN SUMMARY " + "="*25)
    print(f"\nTarget: {args.domain}")
    print(f"Subdomains Found: {len(subdomains)}")
    
    if subdomains:
        for sub_url in sorted(subdomains):
            hostname = urlparse(sub_url).hostname
            if not hostname:
                continue
            
            findings = all_findings.get(hostname, {})
            takeover = findings.get('takeover')
            ports = findings.get('open_ports', [])
            techs = findings.get('technologies', [])
            headers = findings.get('headers')
            paths = findings.get('paths', [])
            endpoints = findings.get('endpoints', [])

            print(f"\n  - Subdomain: {sub_url}")

            if takeover:
                print(f"    | [!!!] POTENTIAL SUBDOMAIN TAKEOVER [!!!]")
                print(f"    |   - Service: {takeover['service']}")
                print(f"    |   - CNAME: {takeover['cname']}")
                print(f"    |   - Fingerprint: '{takeover['fingerprint']}'")

            port_str = ", ".join(map(str, ports)) if ports else "None"
            print(f"    | Open Ports: {port_str}")
            
            if 80 in ports or 443 in ports:
                tech_str = ", ".join(techs) if techs else "Not detected"
                print(f"    | Technologies: {tech_str}")

                if headers and headers['missing']:
                    missing_headers_str = ", ".join(headers['missing'])
                    print(f"    | Missing Headers: {missing_headers_str}")
                elif headers:
                    print(f"    | Missing Headers: None - All important headers found.")
                
                if paths:
                    print(f"    | Interesting Paths Found:")
                    for path_url, status in paths:
                        print(f"      - {path_url} (Status: {status})")
                
                if endpoints:
                    print(f"    | Discovered API Endpoints:")
                    for endpoint in endpoints:
                        print(f"      - {endpoint}")

    print("\n" + "="*64)
    
    # --- Final AI Analysis Phase ---
    generate_ai_summary(all_findings, args.domain)

    print("\n[*] Bot run complete.")


if __name__ == "__main__":
    main()
