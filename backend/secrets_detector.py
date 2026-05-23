"""
Secrets Detector - كاشف المعلومات الحساسة والـ Secrets
يكتشف API Keys, Passwords, Database URLs, Private Keys, إلخ
"""

import re
import json
from typing import List, Dict, Any
from datetime import datetime
import requests
from urllib.parse import urlparse
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class SecretsDetector:
    """Detector for exposed secrets and sensitive information"""
    
    def __init__(self):
        self.detected_secrets = []
        self.session = requests.Session()
    
    # ==================== Secret Patterns ====================
    SECRET_PATTERNS = {
        'AWS_ACCESS_KEY': {
            'pattern': r'AKIA[0-9A-Z]{16}',
            'severity': 'CRITICAL',
            'description': 'AWS Access Key ID'
        },
        'AWS_SECRET_KEY': {
            'pattern': r'aws_secret_access_key\s*=\s*["\']?[A-Za-z0-9/+=]{40}["\']?',
            'severity': 'CRITICAL',
            'description': 'AWS Secret Access Key'
        },
        'GITHUB_TOKEN': {
            'pattern': r'ghp_[A-Za-z0-9_]{36,255}',
            'severity': 'CRITICAL',
            'description': 'GitHub Personal Access Token'
        },
        'GITLAB_TOKEN': {
            'pattern': r'glpat-[A-Za-z0-9_\-]{20,}',
            'severity': 'CRITICAL',
            'description': 'GitLab Personal Access Token'
        },
        'STRIPE_API_KEY': {
            'pattern': r'sk_live_[A-Za-z0-9]{24,}',
            'severity': 'CRITICAL',
            'description': 'Stripe Secret API Key'
        },
        'STRIPE_PUBLISHABLE_KEY': {
            'pattern': r'pk_live_[A-Za-z0-9]{24,}',
            'severity': 'HIGH',
            'description': 'Stripe Publishable Key'
        },
        'SLACK_BOT_TOKEN': {
            'pattern': r'xoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24,32}',
            'severity': 'CRITICAL',
            'description': 'Slack Bot Token'
        },
        'SLACK_WEBHOOK': {
            'pattern': r'https://hooks\.slack\.com/services/[A-Za-z0-9/]+',
            'severity': 'HIGH',
            'description': 'Slack Webhook URL'
        },
        'PRIVATE_KEY': {
            'pattern': r'-----BEGIN (RSA |DSA |EC )?PRIVATE KEY-----',
            'severity': 'CRITICAL',
            'description': 'Private Key (RSA/DSA/EC)'
        },
        'DATABASE_URL': {
            'pattern': r'(mysql|postgresql|mongodb|redis)://[a-zA-Z0-9:@./_\-]+',
            'severity': 'CRITICAL',
            'description': 'Database Connection String'
        },
        'MONGODB_URL': {
            'pattern': r'mongodb\+srv://[a-zA-Z0-9:@./_\-]+',
            'severity': 'CRITICAL',
            'description': 'MongoDB Connection String'
        },
        'API_KEY_GENERIC': {
            'pattern': r'["\']?api[_-]?key["\']?\s*[:=]\s*["\']?[a-zA-Z0-9]{20,}["\']?',
            'severity': 'HIGH',
            'description': 'Generic API Key'
        },
        'BEARER_TOKEN': {
            'pattern': r'Bearer\s+[A-Za-z0-9\-._~+/]+=*',
            'severity': 'HIGH',
            'description': 'Bearer Token'
        },
        'JWT_TOKEN': {
            'pattern': r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+',
            'severity': 'HIGH',
            'description': 'JWT Token'
        },
        'GOOGLE_API_KEY': {
            'pattern': r'AIza[0-9A-Za-z\-_]{35}',
            'severity': 'HIGH',
            'description': 'Google API Key'
        },
        'GOOGLE_OAUTH_CLIENT': {
            'pattern': r'[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com',
            'severity': 'MEDIUM',
            'description': 'Google OAuth Client ID'
        },
        'SENDGRID_API_KEY': {
            'pattern': r'SG\.[A-Za-z0-9_-]{66}',
            'severity': 'CRITICAL',
            'description': 'SendGrid API Key'
        },
        'MAILCHIMP_API_KEY': {
            'pattern': r'[a-f0-9]{32}-us[0-9]{1,2}',
            'severity': 'HIGH',
            'description': 'Mailchimp API Key'
        },
        'TWILIO_API_KEY': {
            'pattern': r'SK[a-z0-9]{32}',
            'severity': 'HIGH',
            'description': 'Twilio API Key'
        },
        'PASSWORD_HARDCODED': {
            'pattern': r'["\']?password["\']?\s*[:=]\s*["\']([^"\']{8,})["\']',
            'severity': 'CRITICAL',
            'description': 'Hardcoded Password'
        },
        'USERNAME_PASSWORD': {
            'pattern': r'["\']?username["\']?\s*[:=]\s*["\']?([a-zA-Z0-9_]+)["\']?.*["\']?password["\']?\s*[:=]\s*["\']?([^"\']{8,})["\']?',
            'severity': 'CRITICAL',
            'description': 'Hardcoded Username and Password'
        },
        'PRIVATE_IP': {
            'pattern': r'(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})',
            'severity': 'MEDIUM',
            'description': 'Private IP Address'
        },
        'INTERNAL_IP': {
            'pattern': r'127\.0\.0\.\d{1,3}|localhost',
            'severity': 'MEDIUM',
            'description': 'Internal/Localhost IP'
        },
        'SSH_KEY': {
            'pattern': r'-----BEGIN OPENSSH PRIVATE KEY-----',
            'severity': 'CRITICAL',
            'description': 'SSH Private Key'
        },
        'PGP_KEY': {
            'pattern': r'-----BEGIN PGP PRIVATE KEY BLOCK-----',
            'severity': 'CRITICAL',
            'description': 'PGP Private Key'
        },
    }
    
    def scan_url(self, target_url: str) -> List[Dict]:
        """Scan URL for exposed secrets"""
        secrets_found = []
        
        try:
            response = self.session.get(target_url, timeout=10)
            
            # فحص الـ HTML
            secrets_found.extend(self._scan_text(response.text, target_url))
            
            # فحص الـ Headers
            secrets_found.extend(self._scan_headers(response.headers, target_url))
            
            # فحص الـ Cookies
            secrets_found.extend(self._scan_cookies(response.cookies, target_url))
            
        except Exception as e:
            logger.error(f"Error scanning URL: {e}")
        
        return secrets_found
    
    def _scan_text(self, text: str, target_url: str) -> List[Dict]:
        """Scan text content for secrets"""
        secrets = []
        
        for secret_type, config in self.SECRET_PATTERNS.items():
            pattern = config['pattern']
            
            matches = re.finditer(pattern, text, re.IGNORECASE | re.MULTILINE)
            
            for match in matches:
                secret_value = match.group(0)
                
                # تجنب False Positives
                if self._is_valid_secret(secret_type, secret_value):
                    secrets.append({
                        'type': secret_type,
                        'severity': config['severity'],
                        'description': config['description'],
                        'value': secret_value[:50] + '...' if len(secret_value) > 50 else secret_value,
                        'url': target_url,
                        'location': 'HTML Body',
                        'timestamp': datetime.now().isoformat()
                    })
        
        return secrets
    
    def _scan_headers(self, headers: Dict, target_url: str) -> List[Dict]:
        """Scan HTTP headers for secrets"""
        secrets = []
        
        sensitive_headers = [
            'Authorization',
            'X-API-Key',
            'X-Auth-Token',
            'X-Access-Token',
            'Cookie',
            'Set-Cookie',
        ]
        
        for header_name in sensitive_headers:
            if header_name in headers:
                header_value = headers[header_name]
                
                # تحقق من أنماط الـ Secrets
                for secret_type, config in self.SECRET_PATTERNS.items():
                    if re.search(config['pattern'], header_value, re.IGNORECASE):
                        secrets.append({
                            'type': secret_type,
                            'severity': config['severity'],
                            'description': f'{config["description"]} in {header_name} header',
                            'value': header_value[:50] + '...',
                            'url': target_url,
                            'location': f'Header: {header_name}',
                            'timestamp': datetime.now().isoformat()
                        })
        
        return secrets
    
    def _scan_cookies(self, cookies: Any, target_url: str) -> List[Dict]:
        """Scan cookies for secrets"""
        secrets = []
        
        try:
            for cookie in cookies:
                # تحقق من قيمة الـ Cookie
                for secret_type, config in self.SECRET_PATTERNS.items():
                    if re.search(config['pattern'], str(cookie.value), re.IGNORECASE):
                        secrets.append({
                            'type': secret_type,
                            'severity': 'MEDIUM',
                            'description': f'{config["description"]} in Cookie: {cookie.name}',
                            'value': str(cookie.value)[:50] + '...',
                            'url': target_url,
                            'location': f'Cookie: {cookie.name}',
                            'timestamp': datetime.now().isoformat()
                        })
        except Exception as e:
            logger.debug(f"Error scanning cookies: {e}")
        
        return secrets
    
    def _is_valid_secret(self, secret_type: str, value: str) -> bool:
        """Verify that detected secret is real and not a false positive"""
        
        # تجنب الأمثلة والـ Placeholders
        false_positives = [
            'example',
            'test',
            'demo',
            'sample',
            'placeholder',
            'xxxxx',
            'yyyyy',
            'zzzzz',
            '1234567890',
        ]
        
        value_lower = value.lower()
        
        for fp in false_positives:
            if fp in value_lower:
                return False
        
        return True
    
    def scan_github_repo(self, repo_url: str) -> List[Dict]:
        """Scan GitHub repository for exposed secrets"""
        secrets = []
        
        try:
            # استخرج اسم المستخدم والمستودع
            match = re.search(r'github\.com/([^/]+)/([^/]+)', repo_url)
            
            if match:
                owner, repo = match.groups()
                
                # الحصول على محتويات المستودع
                api_url = f"https://api.github.com/repos/{owner}/{repo}/contents"
                response = requests.get(api_url, timeout=10)
                
                if response.status_code == 200:
                    contents = response.json()
                    
                    for item in contents:
                        if item['type'] == 'file' and item['name'].endswith(('.py', '.js', '.env', '.txt', '.json')):
                            # احصل على محتوى الملف
                            file_response = requests.get(item['download_url'], timeout=10)
                            
                            if file_response.status_code == 200:
                                file_secrets = self._scan_text(file_response.text, repo_url)
                                secrets.extend(file_secrets)
        
        except Exception as e:
            logger.error(f"Error scanning GitHub repo: {e}")
        
        return secrets
    
    def generate_report(self, secrets: List[Dict]) -> Dict[str, Any]:
        """Generate comprehensive secrets detection report"""
        
        severity_count = {
            'CRITICAL': len([s for s in secrets if s.get('severity') == 'CRITICAL']),
            'HIGH': len([s for s in secrets if s.get('severity') == 'HIGH']),
            'MEDIUM': len([s for s in secrets if s.get('severity') == 'MEDIUM']),
            'LOW': len([s for s in secrets if s.get('severity') == 'LOW']),
        }
        
        return {
            'total_secrets_found': len(secrets),
            'severity_count': severity_count,
            'secrets': secrets,
            'timestamp': datetime.now().isoformat(),
            'recommendations': [
                'Rotate all exposed API keys and tokens immediately',
                'Change all hardcoded passwords',
                'Remove sensitive information from source code',
                'Use environment variables for secrets',
                'Implement secret scanning in CI/CD pipeline',
                'Use tools like git-secrets or TruffleHog',
            ]
        }


# Example usage
if __name__ == "__main__":
    detector = SecretsDetector()
    
    # Scan URL
    secrets = detector.scan_url("https://example.com")
    report = detector.generate_report(secrets)
    
    print(json.dumps(report, indent=2))
