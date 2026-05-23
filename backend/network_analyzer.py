"""
Network Analyzer - محلل الشبكات والخوادم
يفحص المنافذ المفتوحة والخدمات والضعفاء
"""

import socket
import subprocess
import json
import re
from typing import List, Dict, Any
from datetime import datetime
import logging
from urllib.parse import urlparse

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class NetworkAnalyzer:
    """Real network and server analysis"""
    
    # المنافذ الخطرة والخدمات
    DANGEROUS_PORTS = {
        21: {'service': 'FTP', 'severity': 'HIGH', 'description': 'File Transfer Protocol - Unencrypted'},
        23: {'service': 'Telnet', 'severity': 'CRITICAL', 'description': 'Telnet - Unencrypted remote access'},
        3306: {'service': 'MySQL', 'severity': 'CRITICAL', 'description': 'MySQL Database - Exposed'},
        5432: {'service': 'PostgreSQL', 'severity': 'CRITICAL', 'description': 'PostgreSQL Database - Exposed'},
        27017: {'service': 'MongoDB', 'severity': 'CRITICAL', 'description': 'MongoDB Database - Exposed'},
        6379: {'service': 'Redis', 'severity': 'CRITICAL', 'description': 'Redis Cache - Exposed'},
        5984: {'service': 'CouchDB', 'severity': 'CRITICAL', 'description': 'CouchDB Database - Exposed'},
        9200: {'service': 'Elasticsearch', 'severity': 'CRITICAL', 'description': 'Elasticsearch - Exposed'},
        8086: {'service': 'InfluxDB', 'severity': 'CRITICAL', 'description': 'InfluxDB - Exposed'},
        3389: {'service': 'RDP', 'severity': 'HIGH', 'description': 'Remote Desktop Protocol'},
        22: {'service': 'SSH', 'severity': 'MEDIUM', 'description': 'SSH - Check for weak credentials'},
        25: {'service': 'SMTP', 'severity': 'MEDIUM', 'description': 'SMTP - Check for open relay'},
        53: {'service': 'DNS', 'severity': 'MEDIUM', 'description': 'DNS - Check for zone transfer'},
        80: {'service': 'HTTP', 'severity': 'LOW', 'description': 'HTTP - Unencrypted web traffic'},
        443: {'service': 'HTTPS', 'severity': 'LOW', 'description': 'HTTPS - Encrypted web traffic'},
        8080: {'service': 'HTTP Alt', 'severity': 'MEDIUM', 'description': 'HTTP Alternative port'},
        8443: {'service': 'HTTPS Alt', 'severity': 'MEDIUM', 'description': 'HTTPS Alternative port'},
    }
    
    def __init__(self):
        self.vulnerabilities = []
    
    def scan_ports(self, target_url: str, ports: List[int] = None) -> List[Dict]:
        """Scan for open ports and services"""
        vulnerabilities = []
        
        # استخرج الـ hostname
        parsed_url = urlparse(target_url)
        hostname = parsed_url.hostname
        
        if not hostname:
            return vulnerabilities
        
        # استخدم المنافذ الخطرة إذا لم يتم تحديدها
        if ports is None:
            ports = list(self.DANGEROUS_PORTS.keys())
        
        logger.info(f"Scanning ports on {hostname}")
        
        for port in ports:
            if self._is_port_open(hostname, port):
                port_info = self.DANGEROUS_PORTS.get(port, {
                    'service': 'Unknown',
                    'severity': 'MEDIUM',
                    'description': f'Service on port {port}'
                })
                
                vulnerabilities.append({
                    'type': 'OPEN_PORT',
                    'severity': port_info['severity'],
                    'target': hostname,
                    'port': port,
                    'service': port_info['service'],
                    'description': port_info['description'],
                    'recommendation': f'Close port {port} or restrict access',
                    'timestamp': datetime.now().isoformat()
                })
        
        return vulnerabilities
    
    def _is_port_open(self, hostname: str, port: int, timeout: int = 3) -> bool:
        """Check if port is open"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((hostname, port))
            sock.close()
            return result == 0
        except Exception as e:
            logger.debug(f"Error checking port {port}: {e}")
            return False
    
    def scan_dns(self, target_url: str) -> List[Dict]:
        """Scan DNS configuration and zone transfer"""
        vulnerabilities = []
        
        try:
            parsed_url = urlparse(target_url)
            hostname = parsed_url.hostname
            
            if not hostname:
                return vulnerabilities
            
            # احصل على DNS records
            try:
                # A Records
                a_records = socket.gethostbyname_ex(hostname)
                
                if a_records[2]:  # IP addresses
                    logger.info(f"DNS A records for {hostname}: {a_records[2]}")
            except socket.gaierror:
                logger.debug(f"Could not resolve {hostname}")
            
            # فحص Zone Transfer (AXFR)
            try:
                # محاولة Zone Transfer
                result = subprocess.run(
                    ['dig', '@8.8.8.8', hostname, 'AXFR'],
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                
                if 'AXFR' in result.stdout and 'Transfer failed' not in result.stdout:
                    vulnerabilities.append({
                        'type': 'DNS_ZONE_TRANSFER',
                        'severity': 'HIGH',
                        'target': hostname,
                        'description': 'DNS Zone Transfer is allowed (AXFR)',
                        'recommendation': 'Restrict zone transfers to authorized servers only',
                        'timestamp': datetime.now().isoformat()
                    })
            except Exception as e:
                logger.debug(f"Error checking zone transfer: {e}")
        
        except Exception as e:
            logger.error(f"Error scanning DNS: {e}")
        
        return vulnerabilities
    
    def scan_subdomain_enumeration(self, target_url: str) -> List[Dict]:
        """Enumerate subdomains"""
        vulnerabilities = []
        
        try:
            parsed_url = urlparse(target_url)
            domain = parsed_url.hostname
            
            if not domain:
                return vulnerabilities
            
            # قائمة النطاقات الفرعية الشائعة
            common_subdomains = [
                'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'webdisk',
                'ns2', 'cpanel', 'whm', 'autodiscover', 'autoconfig', 'admin', 'api', 'dev',
                'test', 'staging', 'prod', 'blog', 'shop', 'forum', 'help', 'support',
                'cdn', 'static', 'images', 'assets', 'download', 'files', 'upload',
                'app', 'mobile', 'dashboard', 'panel', 'backup', 'old', 'legacy',
            ]
            
            found_subdomains = []
            
            for subdomain in common_subdomains:
                full_domain = f"{subdomain}.{domain}"
                
                try:
                    ip = socket.gethostbyname(full_domain)
                    found_subdomains.append({
                        'subdomain': full_domain,
                        'ip': ip
                    })
                except socket.gaierror:
                    pass
            
            if found_subdomains:
                vulnerabilities.append({
                    'type': 'SUBDOMAIN_ENUMERATION',
                    'severity': 'MEDIUM',
                    'target': domain,
                    'description': f'Found {len(found_subdomains)} subdomains',
                    'subdomains': found_subdomains,
                    'recommendation': 'Review all subdomains for security issues',
                    'timestamp': datetime.now().isoformat()
                })
        
        except Exception as e:
            logger.error(f"Error in subdomain enumeration: {e}")
        
        return vulnerabilities
    
    def check_http_methods(self, target_url: str) -> List[Dict]:
        """Check allowed HTTP methods"""
        vulnerabilities = []
        
        try:
            import requests
            
            # فحص الـ HTTP Methods
            dangerous_methods = ['PUT', 'DELETE', 'TRACE', 'CONNECT']
            
            for method in dangerous_methods:
                try:
                    response = requests.request(method, target_url, timeout=10)
                    
                    # تحقق من الـ Allow header
                    allow_header = response.headers.get('Allow', '')
                    
                    if method in allow_header or response.status_code not in [405, 403]:
                        vulnerabilities.append({
                            'type': 'DANGEROUS_HTTP_METHOD',
                            'severity': 'MEDIUM' if method != 'TRACE' else 'HIGH',
                            'target': target_url,
                            'method': method,
                            'description': f'HTTP {method} method is allowed',
                            'recommendation': f'Disable {method} method',
                            'timestamp': datetime.now().isoformat()
                        })
                except Exception as e:
                    logger.debug(f"Error checking {method}: {e}")
        
        except Exception as e:
            logger.error(f"Error checking HTTP methods: {e}")
        
        return vulnerabilities
    
    def scan_network_full(self, target_url: str) -> Dict[str, Any]:
        """Comprehensive network scan"""
        logger.info(f"Starting full network scan for {target_url}")
        
        all_vulnerabilities = []
        
        # تشغيل جميع الفحوصات
        all_vulnerabilities.extend(self.scan_ports(target_url))
        all_vulnerabilities.extend(self.scan_dns(target_url))
        all_vulnerabilities.extend(self.scan_subdomain_enumeration(target_url))
        all_vulnerabilities.extend(self.check_http_methods(target_url))
        
        # تجميع النتائج
        severity_count = {
            'CRITICAL': len([v for v in all_vulnerabilities if v.get('severity') == 'CRITICAL']),
            'HIGH': len([v for v in all_vulnerabilities if v.get('severity') == 'HIGH']),
            'MEDIUM': len([v for v in all_vulnerabilities if v.get('severity') == 'MEDIUM']),
            'LOW': len([v for v in all_vulnerabilities if v.get('severity') == 'LOW']),
        }
        
        return {
            'target_url': target_url,
            'total_vulnerabilities': len(all_vulnerabilities),
            'severity_count': severity_count,
            'vulnerabilities': all_vulnerabilities,
            'scan_timestamp': datetime.now().isoformat(),
        }


# Example usage
if __name__ == "__main__":
    analyzer = NetworkAnalyzer()
    
    result = analyzer.scan_network_full("https://example.com")
    print(json.dumps(result, indent=2))
