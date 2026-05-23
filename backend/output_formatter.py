"""
Output Formatter - Display results like nmap
Clean, organized, and easy to read
"""

from typing import Dict, List, Any
from datetime import datetime
import sys


class OutputFormatter:
    """Format output like nmap - clean and organized"""
    
    # Color codes
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    RESET = '\033[0m'
    BOLD = '\033[1m'
    
    # Severity colors
    SEVERITY_COLORS = {
        'CRITICAL': RED,
        'HIGH': YELLOW,
        'MEDIUM': MAGENTA,
        'LOW': CYAN,
        'INFO': GREEN,
    }
    
    @staticmethod
    def disable_colors():
        """Disable colors for non-TTY output"""
        OutputFormatter.RED = ''
        OutputFormatter.GREEN = ''
        OutputFormatter.YELLOW = ''
        OutputFormatter.BLUE = ''
        OutputFormatter.MAGENTA = ''
        OutputFormatter.CYAN = ''
        OutputFormatter.WHITE = ''
        OutputFormatter.RESET = ''
        OutputFormatter.BOLD = ''
    
    @staticmethod
    def print_banner():
        """Print VulnScan Pro banner"""
        banner = f"""
{OutputFormatter.BOLD}{OutputFormatter.RED}╔════════════════════════════════════════════════════════════════╗{OutputFormatter.RESET}
{OutputFormatter.BOLD}{OutputFormatter.RED}║{OutputFormatter.RESET}                                                                {OutputFormatter.BOLD}{OutputFormatter.RED}║{OutputFormatter.RESET}
{OutputFormatter.BOLD}{OutputFormatter.RED}║{OutputFormatter.RESET}              VulnScan Pro - Vulnerability Scanner              {OutputFormatter.BOLD}{OutputFormatter.RED}║{OutputFormatter.RESET}
{OutputFormatter.BOLD}{OutputFormatter.RED}║{OutputFormatter.RESET}                                                                {OutputFormatter.BOLD}{OutputFormatter.RED}║{OutputFormatter.RESET}
{OutputFormatter.BOLD}{OutputFormatter.RED}║{OutputFormatter.RESET}                    © 2026 All Rights Reserved                  {OutputFormatter.BOLD}{OutputFormatter.RED}║{OutputFormatter.RESET}
{OutputFormatter.BOLD}{OutputFormatter.RED}║{OutputFormatter.RESET}                                                                {OutputFormatter.BOLD}{OutputFormatter.RED}║{OutputFormatter.RESET}
{OutputFormatter.BOLD}{OutputFormatter.RED}╚════════════════════════════════════════════════════════════════╝{OutputFormatter.RESET}
"""
        print(banner)
    
    @staticmethod
    def print_scan_header(target: str, scan_type: str):
        """Print scan header"""
        print(f"\n{OutputFormatter.BOLD}{OutputFormatter.BLUE}Starting {scan_type.upper()} scan on {target}{OutputFormatter.RESET}")
        print(f"{OutputFormatter.BLUE}Scan started at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{OutputFormatter.RESET}\n")
    
    @staticmethod
    def print_progress(message: str):
        """Print progress message"""
        print(f"{OutputFormatter.CYAN}[*]{OutputFormatter.RESET} {message}")
    
    @staticmethod
    def print_success(message: str):
        """Print success message"""
        print(f"{OutputFormatter.GREEN}[+]{OutputFormatter.RESET} {message}")
    
    @staticmethod
    def print_error(message: str):
        """Print error message"""
        print(f"{OutputFormatter.RED}[-]{OutputFormatter.RESET} {message}")
    
    @staticmethod
    def print_info(message: str):
        """Print info message"""
        print(f"{OutputFormatter.BLUE}[i]{OutputFormatter.RESET} {message}")
    
    @staticmethod
    def print_vulnerability_summary(result: Dict[str, Any]):
        """Print vulnerability summary like nmap"""
        
        print(f"\n{OutputFormatter.BOLD}Nmap scan report for {result.get('target_url', 'Unknown')}{OutputFormatter.RESET}")
        print(f"Scan started at {result.get('scan_timestamp', 'Unknown')}")
        
        severity_count = result.get('severity_count', {})
        total = result.get('total_vulnerabilities', 0)
        
        print(f"\n{OutputFormatter.BOLD}Vulnerability Summary:{OutputFormatter.RESET}")
        print(f"  Total: {total}")
        
        # Print severity breakdown
        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            count = severity_count.get(severity, 0)
            color = OutputFormatter.SEVERITY_COLORS.get(severity, OutputFormatter.RESET)
            
            # Create bar
            bar_length = count * 2 if count > 0 else 0
            bar = '█' * bar_length
            
            print(f"  {color}{severity:8}{OutputFormatter.RESET}: {count:3} {bar}")
        
        print()
    
    @staticmethod
    def print_vulnerabilities(vulnerabilities: List[Dict], limit: int = None):
        """Print vulnerabilities in nmap-like format"""
        
        if not vulnerabilities:
            print(f"{OutputFormatter.GREEN}No vulnerabilities found!{OutputFormatter.RESET}\n")
            return
        
        print(f"{OutputFormatter.BOLD}Vulnerabilities:{OutputFormatter.RESET}\n")
        
        # Sort by severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        sorted_vulns = sorted(
            vulnerabilities,
            key=lambda x: severity_order.get(x.get('severity', 'LOW'), 4)
        )
        
        # Limit results if specified
        if limit:
            sorted_vulns = sorted_vulns[:limit]
        
        for idx, vuln in enumerate(sorted_vulns, 1):
            severity = vuln.get('severity', 'UNKNOWN')
            vuln_type = vuln.get('type', 'Unknown')
            url = vuln.get('url', 'N/A')
            description = vuln.get('description', 'N/A')
            
            color = OutputFormatter.SEVERITY_COLORS.get(severity, OutputFormatter.RESET)
            
            # Print vulnerability entry
            print(f"{idx:3}. {color}{severity:8}{OutputFormatter.RESET} | {vuln_type}")
            print(f"     URL: {url}")
            print(f"     {description[:70]}")
            
            if 'payload' in vuln:
                print(f"     Payload: {vuln.get('payload')[:50]}")
            
            print()
        
        # Show if more results available
        if limit and len(vulnerabilities) > limit:
            remaining = len(vulnerabilities) - limit
            print(f"{OutputFormatter.YELLOW}... and {remaining} more vulnerabilities{OutputFormatter.RESET}\n")
    
    @staticmethod
    def print_ports_scan(ports: List[Dict]):
        """Print ports scan results like nmap"""
        
        if not ports:
            print(f"{OutputFormatter.GREEN}No open ports found!{OutputFormatter.RESET}\n")
            return
        
        print(f"\n{OutputFormatter.BOLD}PORT     STATE  SERVICE      SEVERITY{OutputFormatter.RESET}")
        print("-" * 50)
        
        for port_info in sorted(ports, key=lambda x: x.get('port', 0)):
            port = port_info.get('port', 'N/A')
            service = port_info.get('service', 'Unknown')
            severity = port_info.get('severity', 'MEDIUM')
            
            color = OutputFormatter.SEVERITY_COLORS.get(severity, OutputFormatter.RESET)
            
            print(f"{port:5}/tcp  open   {service:12} {color}{severity}{OutputFormatter.RESET}")
        
        print()
    
    @staticmethod
    def print_secrets(secrets: List[Dict], limit: int = 10):
        """Print secrets in organized format"""
        
        if not secrets:
            print(f"{OutputFormatter.GREEN}No secrets detected!{OutputFormatter.RESET}\n")
            return
        
        print(f"\n{OutputFormatter.BOLD}Secrets Detected:{OutputFormatter.RESET}\n")
        
        # Sort by severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        sorted_secrets = sorted(
            secrets,
            key=lambda x: severity_order.get(x.get('severity', 'LOW'), 4)
        )
        
        for idx, secret in enumerate(sorted_secrets[:limit], 1):
            secret_type = secret.get('type', 'Unknown')
            severity = secret.get('severity', 'MEDIUM')
            value = secret.get('value', 'N/A')
            location = secret.get('location', 'Unknown')
            
            color = OutputFormatter.SEVERITY_COLORS.get(severity, OutputFormatter.RESET)
            
            print(f"{idx:2}. {color}{severity:8}{OutputFormatter.RESET} | {secret_type}")
            print(f"    Value: {value[:50]}")
            print(f"    Location: {location}")
            print()
        
        if len(secrets) > limit:
            print(f"{OutputFormatter.YELLOW}... and {len(secrets) - limit} more secrets{OutputFormatter.RESET}\n")
    
    @staticmethod
    def print_scan_stats(result: Dict[str, Any]):
        """Print scan statistics"""
        
        print(f"\n{OutputFormatter.BOLD}Scan Statistics:{OutputFormatter.RESET}")
        print("-" * 50)
        
        severity_count = result.get('severity_count', {})
        total = result.get('total_vulnerabilities', 0)
        
        critical = severity_count.get('CRITICAL', 0)
        high = severity_count.get('HIGH', 0)
        medium = severity_count.get('MEDIUM', 0)
        low = severity_count.get('LOW', 0)
        
        print(f"Total Vulnerabilities: {total}")
        print(f"  Critical: {critical}")
        print(f"  High:     {high}")
        print(f"  Medium:   {medium}")
        print(f"  Low:      {low}")
        
        # Calculate risk score
        risk_score = (critical * 9) + (high * 7.5) + (medium * 5) + (low * 3)
        risk_level = "CRITICAL" if risk_score > 50 else "HIGH" if risk_score > 30 else "MEDIUM" if risk_score > 10 else "LOW"
        color = OutputFormatter.SEVERITY_COLORS.get(risk_level, OutputFormatter.RESET)
        
        print(f"\nRisk Score: {color}{risk_score:.1f}/100 ({risk_level}){OutputFormatter.RESET}")
        print()
    
    @staticmethod
    def print_full_scan_results(result: Dict[str, Any]):
        """Print full scan results"""
        
        print(f"\n{OutputFormatter.BOLD}{OutputFormatter.BLUE}{'='*60}{OutputFormatter.RESET}")
        print(f"{OutputFormatter.BOLD}VulnScan Pro - Full Scan Results{OutputFormatter.RESET}")
        print(f"{OutputFormatter.BOLD}{OutputFormatter.BLUE}{'='*60}{OutputFormatter.RESET}\n")
        
        target = result.get('target', 'Unknown')
        timestamp = result.get('scan_timestamp', 'Unknown')
        
        print(f"Target: {target}")
        print(f"Scan Time: {timestamp}\n")
        
        scans = result.get('scans', {})
        
        # Vulnerabilities
        vuln_scan = scans.get('vulnerabilities', {})
        if vuln_scan:
            print(f"{OutputFormatter.BOLD}[VULNERABILITIES]{OutputFormatter.RESET}")
            OutputFormatter.print_vulnerability_summary(vuln_scan)
            OutputFormatter.print_vulnerabilities(vuln_scan.get('vulnerabilities', []), limit=5)
        
        # Secrets
        secrets_scan = scans.get('secrets', {})
        if secrets_scan:
            print(f"{OutputFormatter.BOLD}[SECRETS]{OutputFormatter.RESET}")
            OutputFormatter.print_secrets(secrets_scan.get('secrets', []), limit=5)
        
        # Network
        network_scan = scans.get('network', {})
        if network_scan:
            print(f"{OutputFormatter.BOLD}[NETWORK]{OutputFormatter.RESET}")
            OutputFormatter.print_vulnerability_summary(network_scan)
        
        print(f"{OutputFormatter.BOLD}{OutputFormatter.BLUE}{'='*60}{OutputFormatter.RESET}\n")
    
    @staticmethod
    def print_scan_complete(target: str, duration: float = None):
        """Print scan completion message"""
        
        msg = f"Scan complete for {target}"
        if duration:
            msg += f" (completed in {duration:.2f}s)"
        
        print(f"\n{OutputFormatter.GREEN}{OutputFormatter.BOLD}✓ {msg}{OutputFormatter.RESET}\n")


# Disable colors if not TTY
if not sys.stdout.isatty():
    OutputFormatter.disable_colors()
