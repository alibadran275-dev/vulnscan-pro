"""
نظام التقارير الاحترافي - Professional Report Generator
يولد تقارير احترافية بصيغ متعددة
"""

import json
from typing import List, Dict, Any
from datetime import datetime
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
import html

class ReportGenerator:
    """مولد التقارير الاحترافية"""
    
    def __init__(self, scan_result: Dict):
        self.scan_result = scan_result
        self.vulnerabilities = scan_result.get('vulnerabilities', [])
        self.target_url = scan_result.get('target_url', '')
        self.scan_id = scan_result.get('scan_id', '')
        self.timestamp = datetime.now().isoformat()
    
    def generate_html_report(self, filename: str = "report.html") -> str:
        """توليد تقرير HTML احترافي"""
        
        html_content = f"""
        <!DOCTYPE html>
        <html lang="ar" dir="rtl">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>تقرير فحص الثغرات - VulnScan Pro</title>
            <style>
                * {{
                    margin: 0;
                    padding: 0;
                    box-sizing: border-box;
                }}
                
                body {{
                    font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                    background: #f5f5f5;
                    color: #333;
                    line-height: 1.6;
                }}
                
                .container {{
                    max-width: 1200px;
                    margin: 0 auto;
                    padding: 20px;
                }}
                
                .header {{
                    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                    color: white;
                    padding: 40px;
                    border-radius: 10px;
                    margin-bottom: 30px;
                    box-shadow: 0 10px 30px rgba(0,0,0,0.2);
                }}
                
                .header h1 {{
                    font-size: 2.5em;
                    margin-bottom: 10px;
                }}
                
                .header p {{
                    font-size: 1.1em;
                    opacity: 0.9;
                }}
                
                .summary {{
                    display: grid;
                    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
                    gap: 20px;
                    margin-bottom: 30px;
                }}
                
                .summary-card {{
                    background: white;
                    padding: 20px;
                    border-radius: 8px;
                    box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                    text-align: center;
                    border-top: 4px solid #667eea;
                }}
                
                .summary-card.critical {{
                    border-top-color: #e74c3c;
                }}
                
                .summary-card.high {{
                    border-top-color: #f39c12;
                }}
                
                .summary-card.medium {{
                    border-top-color: #f1c40f;
                }}
                
                .summary-card.low {{
                    border-top-color: #3498db;
                }}
                
                .summary-card h3 {{
                    color: #666;
                    font-size: 0.9em;
                    margin-bottom: 10px;
                    text-transform: uppercase;
                }}
                
                .summary-card .number {{
                    font-size: 2.5em;
                    font-weight: bold;
                    color: #667eea;
                }}
                
                .vulnerability {{
                    background: white;
                    padding: 20px;
                    margin-bottom: 20px;
                    border-radius: 8px;
                    box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                    border-left: 5px solid #667eea;
                }}
                
                .vulnerability.critical {{
                    border-left-color: #e74c3c;
                    background-color: #fff5f5;
                }}
                
                .vulnerability.high {{
                    border-left-color: #f39c12;
                    background-color: #fffbf0;
                }}
                
                .vulnerability.medium {{
                    border-left-color: #f1c40f;
                    background-color: #fffef0;
                }}
                
                .vulnerability.low {{
                    border-left-color: #3498db;
                    background-color: #f0f8ff;
                }}
                
                .vulnerability h3 {{
                    color: #333;
                    margin-bottom: 10px;
                    display: flex;
                    justify-content: space-between;
                    align-items: center;
                }}
                
                .severity-badge {{
                    display: inline-block;
                    padding: 5px 15px;
                    border-radius: 20px;
                    font-size: 0.85em;
                    font-weight: bold;
                    color: white;
                }}
                
                .severity-badge.critical {{
                    background: #e74c3c;
                }}
                
                .severity-badge.high {{
                    background: #f39c12;
                }}
                
                .severity-badge.medium {{
                    background: #f1c40f;
                    color: #333;
                }}
                
                .severity-badge.low {{
                    background: #3498db;
                }}
                
                .vuln-details {{
                    margin-top: 15px;
                    padding-top: 15px;
                    border-top: 1px solid #eee;
                }}
                
                .vuln-detail-row {{
                    display: grid;
                    grid-template-columns: 150px 1fr;
                    margin-bottom: 10px;
                    gap: 20px;
                }}
                
                .vuln-detail-label {{
                    font-weight: bold;
                    color: #666;
                }}
                
                .vuln-detail-value {{
                    color: #333;
                    word-break: break-word;
                }}
                
                .code-block {{
                    background: #f4f4f4;
                    padding: 10px;
                    border-radius: 5px;
                    font-family: 'Courier New', monospace;
                    overflow-x: auto;
                    margin: 10px 0;
                }}
                
                .recommendation {{
                    background: #e8f5e9;
                    padding: 15px;
                    border-radius: 5px;
                    margin-top: 10px;
                    border-left: 4px solid #4caf50;
                }}
                
                .recommendation h4 {{
                    color: #2e7d32;
                    margin-bottom: 5px;
                }}
                
                .footer {{
                    margin-top: 50px;
                    padding-top: 20px;
                    border-top: 1px solid #ddd;
                    text-align: center;
                    color: #999;
                    font-size: 0.9em;
                }}
                
                @media print {{
                    body {{
                        background: white;
                    }}
                    .container {{
                        padding: 0;
                    }}
                }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>🔒 تقرير فحص الثغرات</h1>
                    <p>VulnScan Pro - Advanced Vulnerability Intelligence Platform</p>
                </div>
                
                <div class="summary">
                    <div class="summary-card critical">
                        <h3>حرجة</h3>
                        <div class="number">{self.scan_result.get('critical_count', 0)}</div>
                    </div>
                    <div class="summary-card high">
                        <h3>عالية</h3>
                        <div class="number">{self.scan_result.get('high_count', 0)}</div>
                    </div>
                    <div class="summary-card medium">
                        <h3>متوسطة</h3>
                        <div class="number">{self.scan_result.get('medium_count', 0)}</div>
                    </div>
                    <div class="summary-card low">
                        <h3>منخفضة</h3>
                        <div class="number">{self.scan_result.get('low_count', 0)}</div>
                    </div>
                </div>
                
                <div style="background: white; padding: 20px; border-radius: 8px; margin-bottom: 30px; box-shadow: 0 2px 10px rgba(0,0,0,0.1);">
                    <h2>معلومات الفحص</h2>
                    <table style="width: 100%; margin-top: 15px;">
                        <tr>
                            <td style="font-weight: bold; width: 150px;">الهدف:</td>
                            <td>{html.escape(self.target_url)}</td>
                        </tr>
                        <tr>
                            <td style="font-weight: bold;">معرف الفحص:</td>
                            <td>{self.scan_id}</td>
                        </tr>
                        <tr>
                            <td style="font-weight: bold;">وقت البدء:</td>
                            <td>{self.scan_result.get('start_time', 'N/A')}</td>
                        </tr>
                        <tr>
                            <td style="font-weight: bold;">وقت الانتهاء:</td>
                            <td>{self.scan_result.get('end_time', 'N/A')}</td>
                        </tr>
                        <tr>
                            <td style="font-weight: bold;">إجمالي الثغرات:</td>
                            <td>{self.scan_result.get('total_vulnerabilities', 0)}</td>
                        </tr>
                    </table>
                </div>
                
                <h2 style="margin-bottom: 20px;">الثغرات المكتشفة</h2>
                {self._generate_vulnerabilities_html()}
                
                <div class="footer">
                    <p>تم إنشاء هذا التقرير بواسطة VulnScan Pro في {self.timestamp}</p>
                    <p>© 2026 VulnScan Pro. جميع الحقوق محفوظة.</p>
                </div>
            </div>
        </body>
        </html>
        """
        
        # حفظ الملف
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        return filename
    
    def _generate_vulnerabilities_html(self) -> str:
        """توليد HTML للثغرات"""
        html = ""
        
        if not self.vulnerabilities:
            return "<p>لم يتم اكتشاف أي ثغرات.</p>"
        
        for vuln in self.vulnerabilities:
            severity = vuln.get('severity', 'UNKNOWN').lower()
            html += f"""
            <div class="vulnerability {severity}">
                <h3>
                    {html.escape(vuln.get('name', 'Unknown'))}
                    <span class="severity-badge {severity}">{vuln.get('severity', 'UNKNOWN')}</span>
                </h3>
                
                <div class="vuln-details">
                    <div class="vuln-detail-row">
                        <div class="vuln-detail-label">النوع:</div>
                        <div class="vuln-detail-value">{html.escape(vuln.get('type', 'N/A'))}</div>
                    </div>
                    
                    <div class="vuln-detail-row">
                        <div class="vuln-detail-label">الموقع:</div>
                        <div class="vuln-detail-value">{html.escape(vuln.get('location', 'N/A'))}</div>
                    </div>
                    
                    <div class="vuln-detail-row">
                        <div class="vuln-detail-label">الوصف:</div>
                        <div class="vuln-detail-value">{html.escape(vuln.get('description', 'N/A'))}</div>
                    </div>
                    
                    <div class="vuln-detail-row">
                        <div class="vuln-detail-label">الدليل:</div>
                        <div class="vuln-detail-value">
                            <div class="code-block">{html.escape(vuln.get('evidence', 'N/A'))}</div>
                        </div>
                    </div>
                    
                    <div class="vuln-detail-row">
                        <div class="vuln-detail-label">درجة CVSS:</div>
                        <div class="vuln-detail-value">{vuln.get('cvss_score', 'N/A')}/10</div>
                    </div>
                    
                    <div class="vuln-detail-row">
                        <div class="vuln-detail-label">الثقة:</div>
                        <div class="vuln-detail-value">{vuln.get('confidence', 'N/A')}%</div>
                    </div>
                    
                    <div class="recommendation">
                        <h4>التوصية:</h4>
                        <p>{html.escape(vuln.get('recommendation', 'N/A'))}</p>
                    </div>
                </div>
            </div>
            """
        
        return html
    
    def generate_json_report(self, filename: str = "report.json") -> str:
        """توليد تقرير JSON"""
        report = {
            'metadata': {
                'generator': 'VulnScan Pro',
                'version': '1.0',
                'timestamp': self.timestamp,
                'report_type': 'vulnerability_scan',
            },
            'scan_info': {
                'scan_id': self.scan_id,
                'target_url': self.target_url,
                'start_time': self.scan_result.get('start_time'),
                'end_time': self.scan_result.get('end_time'),
                'status': self.scan_result.get('scan_status'),
            },
            'summary': {
                'total_vulnerabilities': self.scan_result.get('total_vulnerabilities', 0),
                'critical': self.scan_result.get('critical_count', 0),
                'high': self.scan_result.get('high_count', 0),
                'medium': self.scan_result.get('medium_count', 0),
                'low': self.scan_result.get('low_count', 0),
                'info': self.scan_result.get('info_count', 0),
            },
            'vulnerabilities': self.vulnerabilities,
        }
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        
        return filename
    
    def generate_csv_report(self, filename: str = "report.csv") -> str:
        """توليد تقرير CSV"""
        import csv
        
        with open(filename, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            
            # الرؤوس
            headers = [
                'ID',
                'Name',
                'Type',
                'Severity',
                'Location',
                'Description',
                'Evidence',
                'Recommendation',
                'CVSS Score',
                'Confidence',
                'Exploitable',
            ]
            writer.writerow(headers)
            
            # البيانات
            for vuln in self.vulnerabilities:
                writer.writerow([
                    vuln.get('id', ''),
                    vuln.get('name', ''),
                    vuln.get('type', ''),
                    vuln.get('severity', ''),
                    vuln.get('location', ''),
                    vuln.get('description', ''),
                    vuln.get('evidence', ''),
                    vuln.get('recommendation', ''),
                    vuln.get('cvss_score', ''),
                    vuln.get('confidence', ''),
                    vuln.get('exploitable', ''),
                ])
        
        return filename
    
    def generate_all_reports(self, output_dir: str = ".") -> Dict[str, str]:
        """توليد جميع التقارير"""
        reports = {
            'html': self.generate_html_report(f"{output_dir}/report.html"),
            'json': self.generate_json_report(f"{output_dir}/report.json"),
            'csv': self.generate_csv_report(f"{output_dir}/report.csv"),
        }
        
        return reports


# ==================== الاختبار ====================

if __name__ == "__main__":
    # بيانات اختبار
    test_result = {
        'scan_id': 'scan_123456',
        'target_url': 'https://example.com',
        'start_time': '2026-05-23T10:00:00',
        'end_time': '2026-05-23T10:15:00',
        'scan_status': 'COMPLETED',
        'total_vulnerabilities': 3,
        'critical_count': 1,
        'high_count': 1,
        'medium_count': 1,
        'low_count': 0,
        'info_count': 0,
        'vulnerabilities': [
            {
                'id': 'sql_001',
                'name': 'SQL Injection',
                'type': 'SQL_INJECTION',
                'severity': 'CRITICAL',
                'location': 'Parameter: user_id',
                'description': 'SQL Injection vulnerability detected',
                'evidence': "' OR '1'='1",
                'recommendation': 'Use Prepared Statements',
                'cvss_score': 9.8,
                'confidence': 95.0,
                'exploitable': True,
            },
        ]
    }
    
    generator = ReportGenerator(test_result)
    reports = generator.generate_all_reports()
    
    print("تم توليد التقارير:")
    for report_type, filename in reports.items():
        print(f"  - {report_type}: {filename}")
