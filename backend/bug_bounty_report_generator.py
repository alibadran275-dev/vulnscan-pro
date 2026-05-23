"""
Bug Bounty Report Generator - توليد تقارير احترافية للـ Bug Bounty
تقارير جاهزة للتقديم على منصات Bug Bounty
"""

import json
import html
from typing import List, Dict, Any
from datetime import datetime
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class BugBountyReportGenerator:
    """توليد تقارير احترافية للـ Bug Bounty"""
    
    SEVERITY_SCORES = {
        'CRITICAL': 9.0,
        'HIGH': 7.5,
        'MEDIUM': 5.0,
        'LOW': 3.0,
        'INFO': 1.0,
    }
    
    def __init__(self):
        self.vulnerabilities = []
    
    def generate_html_report(self, scan_result: Dict[str, Any], title: str = "Security Vulnerability Report") -> str:
        """توليد تقرير HTML احترافي"""
        
        html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{title}</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
        }}
        
        .container {{
            max-width: 1000px;
            margin: 0 auto;
            background: white;
            padding: 40px;
            box-shadow: 0 0 10px rgba(0,0,0,0.1);
        }}
        
        header {{
            border-bottom: 3px solid #dc3545;
            padding-bottom: 20px;
            margin-bottom: 30px;
        }}
        
        h1 {{
            color: #dc3545;
            font-size: 28px;
            margin-bottom: 10px;
        }}
        
        .report-meta {{
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 20px;
            margin-top: 15px;
            font-size: 14px;
        }}
        
        .meta-item {{
            background: #f8f9fa;
            padding: 10px;
            border-left: 3px solid #dc3545;
        }}
        
        .meta-label {{
            font-weight: bold;
            color: #666;
        }}
        
        .summary {{
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 15px;
            margin: 30px 0;
        }}
        
        .summary-card {{
            background: #f8f9fa;
            padding: 20px;
            border-radius: 5px;
            text-align: center;
            border-top: 3px solid #007bff;
        }}
        
        .summary-card.critical {{
            border-top-color: #dc3545;
        }}
        
        .summary-card.high {{
            border-top-color: #fd7e14;
        }}
        
        .summary-card.medium {{
            border-top-color: #ffc107;
        }}
        
        .summary-card.low {{
            border-top-color: #28a745;
        }}
        
        .summary-card h3 {{
            font-size: 24px;
            margin-bottom: 5px;
        }}
        
        .summary-card p {{
            font-size: 12px;
            color: #666;
        }}
        
        .vulnerability {{
            border: 1px solid #ddd;
            border-radius: 5px;
            margin-bottom: 20px;
            overflow: hidden;
        }}
        
        .vuln-header {{
            background: #f8f9fa;
            padding: 15px;
            border-bottom: 1px solid #ddd;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        
        .vuln-title {{
            font-weight: bold;
            font-size: 16px;
        }}
        
        .severity-badge {{
            padding: 5px 10px;
            border-radius: 3px;
            color: white;
            font-weight: bold;
            font-size: 12px;
        }}
        
        .severity-critical {{
            background: #dc3545;
        }}
        
        .severity-high {{
            background: #fd7e14;
        }}
        
        .severity-medium {{
            background: #ffc107;
            color: #333;
        }}
        
        .severity-low {{
            background: #28a745;
        }}
        
        .vuln-body {{
            padding: 15px;
        }}
        
        .vuln-section {{
            margin-bottom: 15px;
        }}
        
        .vuln-section-title {{
            font-weight: bold;
            color: #333;
            margin-bottom: 8px;
            font-size: 14px;
        }}
        
        .vuln-section-content {{
            background: #f8f9fa;
            padding: 10px;
            border-radius: 3px;
            font-size: 13px;
            line-height: 1.5;
            word-break: break-all;
        }}
        
        code {{
            background: #f8f9fa;
            padding: 2px 4px;
            border-radius: 3px;
            font-family: 'Courier New', monospace;
            font-size: 12px;
        }}
        
        .recommendations {{
            background: #e8f4f8;
            border-left: 4px solid #17a2b8;
            padding: 15px;
            margin-top: 15px;
            border-radius: 3px;
        }}
        
        .recommendations h4 {{
            color: #17a2b8;
            margin-bottom: 10px;
        }}
        
        .recommendations ol {{
            margin-left: 20px;
        }}
        
        .recommendations li {{
            margin-bottom: 8px;
            font-size: 13px;
        }}
        
        footer {{
            margin-top: 40px;
            padding-top: 20px;
            border-top: 1px solid #ddd;
            text-align: center;
            color: #666;
            font-size: 12px;
        }}
        
        .page-break {{
            page-break-after: always;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🔒 Security Vulnerability Report</h1>
            <div class="report-meta">
                <div class="meta-item">
                    <span class="meta-label">Target:</span> {html.escape(scan_result.get('target_url', 'N/A'))}
                </div>
                <div class="meta-item">
                    <span class="meta-label">Date:</span> {scan_result.get('scan_timestamp', datetime.now().isoformat())}
                </div>
                <div class="meta-item">
                    <span class="meta-label">Total Vulnerabilities:</span> {scan_result.get('total_vulnerabilities', 0)}
                </div>
                <div class="meta-item">
                    <span class="meta-label">Report ID:</span> {self._generate_report_id()}
                </div>
            </div>
        </header>
        
        <div class="summary">
"""
        
        # إضافة ملخص الشدة
        severity_count = scan_result.get('severity_count', {})
        
        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            count = severity_count.get(severity, 0)
            severity_lower = severity.lower()
            html_content += f"""
            <div class="summary-card {severity_lower}">
                <h3>{count}</h3>
                <p>{severity} Issues</p>
            </div>
"""
        
        html_content += """
        </div>
        
        <h2 style="margin-top: 30px; margin-bottom: 20px; color: #333;">Detailed Findings</h2>
"""
        
        # إضافة الثغرات
        vulnerabilities = scan_result.get('vulnerabilities', [])
        
        for idx, vuln in enumerate(vulnerabilities, 1):
            severity = vuln.get('severity', 'UNKNOWN')
            severity_lower = severity.lower()
            
            html_content += f"""
        <div class="vulnerability">
            <div class="vuln-header">
                <span class="vuln-title">#{idx} - {html.escape(vuln.get('type', 'Unknown'))}</span>
                <span class="severity-badge severity-{severity_lower}">{severity}</span>
            </div>
            <div class="vuln-body">
                <div class="vuln-section">
                    <div class="vuln-section-title">Description</div>
                    <div class="vuln-section-content">{html.escape(vuln.get('description', 'N/A'))}</div>
                </div>
                
                <div class="vuln-section">
                    <div class="vuln-section-title">Affected URL</div>
                    <div class="vuln-section-content"><code>{html.escape(vuln.get('url', 'N/A'))}</code></div>
                </div>
"""
            
            if 'payload' in vuln:
                html_content += f"""
                <div class="vuln-section">
                    <div class="vuln-section-title">Payload</div>
                    <div class="vuln-section-content"><code>{html.escape(vuln.get('payload', 'N/A'))}</code></div>
                </div>
"""
            
            if 'evidence' in vuln:
                html_content += f"""
                <div class="vuln-section">
                    <div class="vuln-section-title">Evidence</div>
                    <div class="vuln-section-content">{html.escape(str(vuln.get('evidence', 'N/A'))[:500])}</div>
                </div>
"""
            
            if 'recommendation' in vuln:
                html_content += f"""
                <div class="recommendations">
                    <h4>Remediation</h4>
                    <p>{html.escape(vuln.get('recommendation', 'N/A'))}</p>
                </div>
"""
            
            html_content += """
            </div>
        </div>
"""
        
        # إضافة التوصيات العامة
        html_content += """
        <div style="margin-top: 40px;">
            <h2 style="color: #333; margin-bottom: 20px;">General Recommendations</h2>
            <div class="recommendations">
                <ol>
                    <li>Implement a Web Application Firewall (WAF)</li>
                    <li>Use parameterized queries to prevent SQL Injection</li>
                    <li>Implement Content Security Policy (CSP) headers</li>
                    <li>Enable HTTPS/TLS with strong ciphers</li>
                    <li>Implement proper input validation and sanitization</li>
                    <li>Use security headers (X-Frame-Options, X-Content-Type-Options, etc.)</li>
                    <li>Implement CSRF protection tokens</li>
                    <li>Regular security testing and code reviews</li>
                    <li>Keep all dependencies and frameworks updated</li>
                    <li>Implement proper access controls and authentication</li>
                </ol>
            </div>
        </div>
        
        <footer>
            <p>This report was generated by VulnScan Pro - Advanced Vulnerability Intelligence Platform</p>
            <p>© 2026 VulnScan Pro. All rights reserved.</p>
        </footer>
    </div>
</body>
</html>
"""
        
        return html_content
    
    def generate_json_report(self, scan_result: Dict[str, Any]) -> str:
        """توليد تقرير JSON"""
        
        report = {
            'report_id': self._generate_report_id(),
            'title': 'Security Vulnerability Report',
            'target_url': scan_result.get('target_url'),
            'scan_timestamp': scan_result.get('scan_timestamp'),
            'summary': {
                'total_vulnerabilities': scan_result.get('total_vulnerabilities'),
                'severity_distribution': scan_result.get('severity_count', {}),
            },
            'vulnerabilities': scan_result.get('vulnerabilities', []),
            'recommendations': self._get_recommendations(),
        }
        
        return json.dumps(report, indent=2)
    
    def generate_markdown_report(self, scan_result: Dict[str, Any]) -> str:
        """توليد تقرير Markdown"""
        
        md_content = f"""# Security Vulnerability Report

## Executive Summary

- **Target:** {scan_result.get('target_url')}
- **Scan Date:** {scan_result.get('scan_timestamp')}
- **Total Vulnerabilities:** {scan_result.get('total_vulnerabilities')}
- **Report ID:** {self._generate_report_id()}

## Vulnerability Summary

| Severity | Count |
|----------|-------|
"""
        
        severity_count = scan_result.get('severity_count', {})
        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            count = severity_count.get(severity, 0)
            md_content += f"| {severity} | {count} |\n"
        
        md_content += "\n## Detailed Findings\n\n"
        
        vulnerabilities = scan_result.get('vulnerabilities', [])
        
        for idx, vuln in enumerate(vulnerabilities, 1):
            md_content += f"""
### #{idx} - {vuln.get('type', 'Unknown')}

**Severity:** {vuln.get('severity', 'UNKNOWN')}

**Description:** {vuln.get('description', 'N/A')}

**Affected URL:** `{vuln.get('url', 'N/A')}`

"""
            
            if 'payload' in vuln:
                md_content += f"**Payload:** `{vuln.get('payload')}`\n\n"
            
            if 'recommendation' in vuln:
                md_content += f"**Remediation:** {vuln.get('recommendation')}\n\n"
        
        md_content += "\n## General Recommendations\n\n"
        
        for idx, rec in enumerate(self._get_recommendations(), 1):
            md_content += f"{idx}. {rec}\n"
        
        return md_content
    
    def _generate_report_id(self) -> str:
        """توليد معرف التقرير"""
        import hashlib
        import time
        
        hash_input = f"{datetime.now().isoformat()}{time.time()}".encode()
        return hashlib.md5(hash_input).hexdigest()[:12].upper()
    
    def _get_recommendations(self) -> List[str]:
        """الحصول على التوصيات العامة"""
        return [
            "Implement a Web Application Firewall (WAF)",
            "Use parameterized queries to prevent SQL Injection",
            "Implement Content Security Policy (CSP) headers",
            "Enable HTTPS/TLS with strong ciphers",
            "Implement proper input validation and sanitization",
            "Use security headers (X-Frame-Options, X-Content-Type-Options, etc.)",
            "Implement CSRF protection tokens",
            "Regular security testing and code reviews",
            "Keep all dependencies and frameworks updated",
            "Implement proper access controls and authentication",
        ]


# مثال الاستخدام
if __name__ == "__main__":
    generator = BugBountyReportGenerator()
    
    # مثال على النتيجة
    sample_result = {
        'target_url': 'https://example.com',
        'scan_timestamp': datetime.now().isoformat(),
        'total_vulnerabilities': 5,
        'severity_count': {
            'CRITICAL': 1,
            'HIGH': 2,
            'MEDIUM': 2,
            'LOW': 0,
        },
        'vulnerabilities': [
            {
                'type': 'SQL_INJECTION',
                'severity': 'CRITICAL',
                'url': 'https://example.com/?id=1',
                'payload': "' OR '1'='1",
                'description': 'SQL Injection vulnerability detected',
                'recommendation': 'Use parameterized queries',
            }
        ]
    }
    
    # توليد التقارير
    html_report = generator.generate_html_report(sample_result)
    json_report = generator.generate_json_report(sample_result)
    md_report = generator.generate_markdown_report(sample_result)
    
    # حفظ التقارير
    with open('report.html', 'w') as f:
        f.write(html_report)
    
    with open('report.json', 'w') as f:
        f.write(json_report)
    
    with open('report.md', 'w') as f:
        f.write(md_report)
    
    print("Reports generated successfully!")
