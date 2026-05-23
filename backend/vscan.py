#!/usr/bin/env python3
"""
VulnScan Pro - Advanced Vulnerability Intelligence Platform
Simple CLI Tool - Easy to use like nmap

Usage:
    vscan -s https://example.com          # Quick scan
    vscan -A https://example.com          # Full scan
    vscan -p https://example.com          # Port scan
    vscan -S https://example.com          # Secrets scan
    vscan -N https://example.com          # Network scan
    vscan -r https://example.com          # Generate report
"""

import argparse
import sys
import json
from datetime import datetime
from typing import Dict, Any
import logging

# Import all scanners
from real_vulnerability_scanner import RealVulnerabilityScanner
from secrets_detector import SecretsDetector
from network_analyzer import NetworkAnalyzer
from bug_bounty_report_generator import BugBountyReportGenerator
from output_formatter import OutputFormatter

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(levelname)s: %(message)s'
)
logger = logging.getLogger(__name__)


class VulnScanCLI:
    """VulnScan Pro CLI Interface"""
    
    def __init__(self):
        self.vuln_scanner = RealVulnerabilityScanner()
        self.secrets_detector = SecretsDetector()
        self.network_analyzer = NetworkAnalyzer()
        self.report_generator = BugBountyReportGenerator()
        self.results = {}
        self.start_time = datetime.now()
    
    def print_banner(self):
        """Print VulnScan Pro banner"""
        OutputFormatter.print_banner()
    
    def print_progress(self, message: str):
        """Print progress message"""
        OutputFormatter.print_progress(message)
    
    def print_success(self, message: str):
        """Print success message"""
        OutputFormatter.print_success(message)
    
    def print_error(self, message: str):
        """Print error message"""
        OutputFormatter.print_error(message)
    
    def print_info(self, message: str):
        """Print info message"""
        OutputFormatter.print_info(message)
    
    def quick_scan(self, target: str) -> Dict[str, Any]:
        """Quick vulnerability scan (-s)"""
        OutputFormatter.print_scan_header(target, "quick")
        
        result = self.vuln_scanner.full_scan(target)
        
        OutputFormatter.print_vulnerability_summary(result)
        OutputFormatter.print_vulnerabilities(result.get('vulnerabilities', []), limit=10)
        OutputFormatter.print_scan_stats(result)
        
        duration = (datetime.now() - self.start_time).total_seconds()
        OutputFormatter.print_scan_complete(target, duration)
        
        return result
    
    def full_scan(self, target: str) -> Dict[str, Any]:
        """Full comprehensive scan (-A)"""
        OutputFormatter.print_scan_header(target, "full")
        
        all_results = {
            'target': target,
            'scan_timestamp': datetime.now().isoformat(),
            'scans': {}
        }
        
        # Vulnerability scan
        self.print_progress("Running vulnerability scan...")
        vuln_result = self.vuln_scanner.full_scan(target)
        all_results['scans']['vulnerabilities'] = vuln_result
        
        # Secrets scan
        self.print_progress("Running secrets detection...")
        secrets = self.secrets_detector.scan_url(target)
        all_results['scans']['secrets'] = {
            'total': len(secrets),
            'secrets': secrets
        }
        
        # Network scan
        self.print_progress("Running network analysis...")
        network_result = self.network_analyzer.scan_network_full(target)
        all_results['scans']['network'] = network_result
        
        # Print summary
        OutputFormatter.print_full_scan_results(all_results)
        
        duration = (datetime.now() - self.start_time).total_seconds()
        OutputFormatter.print_scan_complete(target, duration)
        
        return all_results
    
    def port_scan(self, target: str) -> Dict[str, Any]:
        """Port scan (-p)"""
        OutputFormatter.print_scan_header(target, "port")
        
        result = self.network_analyzer.scan_ports(target)
        
        OutputFormatter.print_ports_scan(result)
        
        duration = (datetime.now() - self.start_time).total_seconds()
        OutputFormatter.print_scan_complete(target, duration)
        
        return {'ports': result}
    
    def secrets_scan(self, target: str) -> Dict[str, Any]:
        """Secrets detection scan (-S)"""
        OutputFormatter.print_scan_header(target, "secrets")
        
        secrets = self.secrets_detector.scan_url(target)
        
        OutputFormatter.print_secrets(secrets)
        
        duration = (datetime.now() - self.start_time).total_seconds()
        OutputFormatter.print_scan_complete(target, duration)
        
        return self.secrets_detector.generate_report(secrets)
    
    def network_scan(self, target: str) -> Dict[str, Any]:
        """Network analysis scan (-N)"""
        OutputFormatter.print_scan_header(target, "network")
        
        result = self.network_analyzer.scan_network_full(target)
        
        OutputFormatter.print_vulnerability_summary(result)
        OutputFormatter.print_vulnerabilities(result.get('vulnerabilities', []), limit=10)
        OutputFormatter.print_scan_stats(result)
        
        duration = (datetime.now() - self.start_time).total_seconds()
        OutputFormatter.print_scan_complete(target, duration)
        
        return result
    
    def generate_report(self, target: str, scan_type: str = 'full', output_format: str = 'html') -> str:
        """Generate report (-r)"""
        self.print_progress(f"Generating {output_format.upper()} report for {target}")
        
        # Run full scan if not already done
        if not self.results:
            self.results = self.full_scan(target)
        
        # Generate report based on format
        if output_format == 'html':
            report = self.report_generator.generate_html_report(self.results.get('scans', {}).get('vulnerabilities', {}))
            filename = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        elif output_format == 'json':
            report = self.report_generator.generate_json_report(self.results.get('scans', {}).get('vulnerabilities', {}))
            filename = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        elif output_format == 'markdown':
            report = self.report_generator.generate_markdown_report(self.results.get('scans', {}).get('vulnerabilities', {}))
            filename = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        else:
            self.print_error(f"Unknown format: {output_format}")
            return ""
        
        # Save report
        with open(filename, 'w') as f:
            f.write(report)
        
        self.print_success(f"Report saved to {filename}")
        return filename
    



def main():
    """Main CLI entry point"""
    
    cli = VulnScanCLI()
    
    parser = argparse.ArgumentParser(
        prog='vscan',
        description='VulnScan Pro - Advanced Vulnerability Intelligence Platform',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  vscan -s https://example.com              # Quick scan
  vscan -A https://example.com              # Full scan
  vscan -p https://example.com              # Port scan
  vscan -S https://example.com              # Secrets scan
  vscan -N https://example.com              # Network scan
  vscan -r https://example.com -f html      # Generate HTML report
  vscan -r https://example.com -f json      # Generate JSON report
        """
    )
    
    parser.add_argument('target', nargs='?', help='Target URL to scan')
    parser.add_argument('-s', '--quick', action='store_true', help='Quick vulnerability scan')
    parser.add_argument('-A', '--all', action='store_true', help='Full comprehensive scan')
    parser.add_argument('-p', '--ports', action='store_true', help='Port scan')
    parser.add_argument('-S', '--secrets', action='store_true', help='Secrets detection scan')
    parser.add_argument('-N', '--network', action='store_true', help='Network analysis scan')
    parser.add_argument('-r', '--report', action='store_true', help='Generate report')
    parser.add_argument('-f', '--format', choices=['html', 'json', 'markdown'], default='html', help='Report format')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    
    args = parser.parse_args()
    
    # Print banner
    cli.print_banner()
    
    # Validate target
    if not args.target:
        parser.print_help()
        sys.exit(1)
    
    # Validate target URL
    if not args.target.startswith(('http://', 'https://')):
        args.target = f'https://{args.target}'
    
    try:
        # Execute scan based on arguments
        if args.quick or (not args.all and not args.ports and not args.secrets and not args.network and not args.report):
            cli.quick_scan(args.target)
        elif args.all:
            cli.full_scan(args.target)
        elif args.ports:
            cli.port_scan(args.target)
        elif args.secrets:
            cli.secrets_scan(args.target)
        elif args.network:
            cli.network_scan(args.target)
        elif args.report:
            cli.generate_report(args.target, output_format=args.format)
    
    except KeyboardInterrupt:
        cli.print_error("Scan interrupted by user")
        sys.exit(1)
    except Exception as e:
        cli.print_error(f"Error: {str(e)}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
