# AI-Powered Bug Bounty Bot

This is a modular and extensible bug bounty assistant designed to automate the initial phases of reconnaissance and vulnerability analysis. The bot uses a combination of traditional scanning techniques and an AI-powered analysis engine to produce a prioritized, actionable attack plan.

## Features

The bot is composed of several modules that work together to provide a comprehensive security scan:

### 1. Reconnaissance Module
- **Subdomain Enumeration:** Discovers active subdomains using a common wordlist.
- **Port Scanning:** Scans discovered subdomains for common open TCP ports to identify running services.

### 2. Vulnerability Analysis Module
- **Subdomain Takeover Detection:** Checks for high-impact subdomain takeover vulnerabilities by analyzing CNAME records.
- **Custom Technology Detection:** A stable, custom-built engine identifies web technologies (CMS, frameworks, servers) by analyzing HTTP headers and page content.
- **Security Header Analysis:** Inspects HTTP headers for missing or misconfigured security settings (e.g., CSP, HSTS).
- **Directory & File Discovery:** Searches for potentially sensitive hidden paths and files (e.g., `/admin`, `.env`).
- **API Endpoint Discovery:** Scrapes linked JavaScript files to find potential API endpoints.

### 3. AI-Powered Analysis & Strategy Module
- **Holistic Analysis:** Ingests all the data from the scanning modules.
- **Prioritized Attack Plan:** Generates a professional Markdown report that provides an executive summary and a prioritized list of actionable steps for a security researcher to take.

## Installation

1.  **Clone the repository (or download the files).**

2.  **Navigate to the project directory:**
    ```bash
    cd ai_bug_bounty_bot
    ```

3.  **Install the required Python libraries:**
    ```bash
    pip install -r requirements.txt
    ```

## Usage

Run the bot from your terminal, specifying the target domain with the `--domain` flag.

```bash
python main.py --domain example.com
```

The bot will perform the full scan and print a summary to the console. It will also generate a detailed report in Markdown format named `report-example_com.md` in the project directory.
