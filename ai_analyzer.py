import json
import os

def generate_ai_summary(findings, domain):
    """
    Analyzes the collected findings to generate a summary and a prioritized attack plan.
    This simulates an AI security analyst's thought process.
    """
    print("\n[*] Generating AI-Powered Analysis & Attack Plan...")
    
    # --- AI Analysis Simulation ---
    # In a real-world application, this logic would be part of a sophisticated
    # expert system or a call to a large language model. Here, we codify the
    # expert knowledge directly.

    executive_summary = f"The automated scan of '{domain}' has identified several areas of potential interest for a bug bounty hunter. The attack surface includes multiple subdomains with a variety of web technologies and services. Key findings include the identification of known software stacks (like WordPress and Shopify), widespread missing security headers, and the discovery of numerous hidden paths and API endpoints. This report outlines a prioritized plan to investigate these findings."

    attack_plan = []
    high_priority_targets = set()

    # Rule 1: Prioritize Subdomain Takeovers (CRITICAL)
    for hostname, data in findings.items():
        if data.get('takeover'):
            vuln = data['takeover']
            plan_item = (0, f"**CRITICAL PRIORITY: Potential Subdomain Takeover on `{hostname}`**\n"
                            f"   - **Reasoning:** The subdomain's CNAME record (`{vuln['cname']}`) points to `{vuln['service']}`, which responded with a fingerprint indicating it is not in use: `{vuln['fingerprint']}`. This is a strong indicator of a potential takeover.\n"
                            f"   - **Action Items:**\n"
                            f"     a. Immediately attempt to register a page or account on `{vuln['service']}` using the name `{hostname}`.\n"
                            f"     b. If successful, you can host arbitrary content on the target's official subdomain. This is a critical finding.")
            attack_plan.append(plan_item)
            high_priority_targets.add(hostname)

    # Rule 2: Prioritize known, vulnerable software (e.g., CMS)
    for hostname, data in findings.items():
        if hostname in high_priority_targets: continue
        if 'WordPress' in data.get('technologies', []):
            plan_item = (1, f"**High Priority: Investigate WordPress Site (`{hostname}`)**\n"
                            f"   - **Reasoning:** WordPress sites are complex and common targets. The presence of themes, plugins, and user accounts creates a large attack surface.\n"
                            f"   - **Action Items:**\n"
                            f"     a. Use a dedicated WordPress scanner (like WPScan) to enumerate plugins, themes, and users.\n"
                            f"     b. Manually check `robots.txt` and `sitemap.xml` if found.\n"
                            f"     c. The bot found these missing headers: `{', '.join(data.get('headers', {}).get('missing', []))}`. This lowers the site's defense against XSS if a vulnerability is found.")
            attack_plan.append(plan_item)
            high_priority_targets.add(hostname)

    # Rule 3: Prioritize subdomains with many discovered API endpoints
    for hostname, data in findings.items():
        if hostname in high_priority_targets: continue
        endpoints = data.get('endpoints', [])
        if len(endpoints) > 5: # Arbitrary threshold for "many"
            plan_item = (2, f"**Priority: Analyze Discovered API Endpoints on `{hostname}`**\n"
                            f"   - **Reasoning:** This subdomain exposed {len(endpoints)} potential API endpoints. APIs are a direct path to the application's backend logic and data.\n"
                            f"   - **Action Items:**\n"
                            f"     a. Focus on endpoints containing keywords like `auth`, `user`, `admin`, `payment`.\n"
                            f"     b. Use a tool like Postman or Burp Suite to send requests to these endpoints. Test for common API vulnerabilities like IDOR, authentication bypass, rate limiting issues, and injection flaws.")
            attack_plan.append(plan_item)
            high_priority_targets.add(hostname)

    # Rule 4: Note interesting files found
    for hostname, data in findings.items():
        if hostname in high_priority_targets: continue
        paths = data.get('paths', [])
        interesting_files = [p for p, s in paths if s == 200 and ('robots.txt' in p or 'sitemap.xml' in p)]
        if interesting_files:
            plan_item = (3, f"**Priority: Review Sensitive Files on `{hostname}`**\n"
                            f"   - **Reasoning:** The files `{'` and `'.join(interesting_files)}` were found with a 200 OK status. These files can leak paths to hidden or administrative sections of the website.\n"
                            f"   - **Action Items:**\n"
                            f"     a. Manually review the contents of these files for disallowed paths that might be accessible.")
            attack_plan.append(plan_item)
            high_priority_targets.add(hostname)

    # Rule 5: General advice on missing headers
    attack_plan.append((4, "**General Task: Report Missing Security Headers**\n"
                           "   - **Reasoning:** Many subdomains are missing key security headers. While often considered low-priority, these can be easy findings to report and can increase the impact of other vulnerabilities (like XSS).\n"
                           "   - **Action Items:**\n"
                           "     a. For any subdomain where you find another bug, mention the missing headers in your report to add weight to your finding."))

    # --- Report Generation ---
    report_content = f"# AI-Powered Security Report for {domain}\n\n"
    report_content += "## 1. Executive Summary\n\n"
    report_content += executive_summary + "\n\n"
    report_content += "## 2. Prioritized Attack Plan\n\n"
    
    # Sort plan by priority (lower number is higher priority)
    attack_plan.sort()
    
    for i, (priority, item) in enumerate(attack_plan, 1):
        report_content += f"### {i}. {item}\n\n"
        
    report_filename = f"report-{domain.replace('.', '_')}.md"
    try:
        # Ensure the file is written in the main bot directory
        bot_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        report_path = os.path.join(bot_dir, report_filename)
        
        with open(report_path, 'w', encoding='utf-8') as f:
            f.write(report_content)
        print(f"[+] AI analysis complete. Report saved to: {report_path}")
    except IOError as e:
        print(f"[!] Error saving AI report: {e}")
