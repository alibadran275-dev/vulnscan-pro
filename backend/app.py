"""
VulnScan Pro - API الرئيسي
Flask API للتطبيق الرئيسي
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
from datetime import datetime
import os
from dotenv import load_dotenv

from vulnerability_scanner import VulnerabilityScanner, ScanResult
from behavioral_prediction_engine import BehavioralPredictionEngine
from report_generator import ReportGenerator

load_dotenv()

app = Flask(__name__)
CORS(app)

# متغيرات عامة
scanner = VulnerabilityScanner()
prediction_engine = BehavioralPredictionEngine()
active_scans = {}

# ==================== Routes ====================

@app.route('/api/health', methods=['GET'])
def health_check():
    """فحص صحة الخادم"""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat(),
        'version': '1.0.0',
    }), 200

@app.route('/api/scan', methods=['POST'])
def start_scan():
    """بدء فحص جديد"""
    data = request.get_json()
    
    if not data or 'target_url' not in data:
        return jsonify({'error': 'target_url is required'}), 400
    
    target_url = data.get('target_url')
    scan_type = data.get('scan_type', 'full')
    
    try:
        # بدء الفحص
        result = scanner.scan(target_url, scan_type)
        
        # حفظ نتيجة الفحص
        active_scans[result.scan_id] = result.to_dict()
        
        return jsonify({
            'scan_id': result.scan_id,
            'status': 'started',
            'target_url': target_url,
            'timestamp': datetime.now().isoformat(),
        }), 202
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/scan/<scan_id>', methods=['GET'])
def get_scan_result(scan_id):
    """الحصول على نتائج الفحص"""
    if scan_id not in active_scans:
        return jsonify({'error': 'Scan not found'}), 404
    
    result = active_scans[scan_id]
    
    return jsonify({
        'scan_id': scan_id,
        'result': result,
        'timestamp': datetime.now().isoformat(),
    }), 200

@app.route('/api/scan/<scan_id>/vulnerabilities', methods=['GET'])
def get_vulnerabilities(scan_id):
    """الحصول على الثغرات من الفحص"""
    if scan_id not in active_scans:
        return jsonify({'error': 'Scan not found'}), 404
    
    result = active_scans[scan_id]
    vulnerabilities = result.get('vulnerabilities', [])
    
    # تصفية حسب الخطورة
    severity_filter = request.args.get('severity')
    if severity_filter:
        vulnerabilities = [v for v in vulnerabilities if v.get('severity') == severity_filter]
    
    return jsonify({
        'scan_id': scan_id,
        'count': len(vulnerabilities),
        'vulnerabilities': vulnerabilities,
    }), 200

@app.route('/api/predict', methods=['POST'])
def predict_vulnerabilities():
    """التنبؤ بالثغرات المحتملة"""
    data = request.get_json()
    
    if not data or 'code' not in data:
        return jsonify({'error': 'code is required'}), 400
    
    code = data.get('code')
    
    try:
        predictions = prediction_engine.predict_vulnerabilities(code)
        overall_risk = prediction_engine.calculate_overall_risk_score(predictions)
        
        return jsonify({
            'predictions': predictions,
            'overall_risk_score': overall_risk,
            'prediction_count': len(predictions),
            'timestamp': datetime.now().isoformat(),
        }), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/report/<scan_id>', methods=['GET'])
def generate_report(scan_id):
    """توليد تقرير الفحص"""
    if scan_id not in active_scans:
        return jsonify({'error': 'Scan not found'}), 404
    
    result = active_scans[scan_id]
    report_format = request.args.get('format', 'html')
    
    try:
        generator = ReportGenerator(result)
        
        if report_format == 'json':
            filename = generator.generate_json_report(f"/tmp/{scan_id}.json")
        elif report_format == 'csv':
            filename = generator.generate_csv_report(f"/tmp/{scan_id}.csv")
        else:
            filename = generator.generate_html_report(f"/tmp/{scan_id}.html")
        
        return jsonify({
            'scan_id': scan_id,
            'report_format': report_format,
            'filename': filename,
            'timestamp': datetime.now().isoformat(),
        }), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/statistics', methods=['GET'])
def get_statistics():
    """الحصول على إحصائيات الفحوصات"""
    total_scans = len(active_scans)
    total_vulnerabilities = sum(
        len(scan.get('vulnerabilities', [])) 
        for scan in active_scans.values()
    )
    
    severity_counts = {
        'CRITICAL': 0,
        'HIGH': 0,
        'MEDIUM': 0,
        'LOW': 0,
        'INFO': 0,
    }
    
    for scan in active_scans.values():
        for key in severity_counts:
            severity_counts[key] += scan.get(f'{key.lower()}_count', 0)
    
    return jsonify({
        'total_scans': total_scans,
        'total_vulnerabilities': total_vulnerabilities,
        'severity_distribution': severity_counts,
        'timestamp': datetime.now().isoformat(),
    }), 200

@app.route('/api/scans', methods=['GET'])
def list_scans():
    """قائمة جميع الفحوصات"""
    scans = []
    for scan_id, result in active_scans.items():
        scans.append({
            'scan_id': scan_id,
            'target_url': result.get('target_url'),
            'start_time': result.get('start_time'),
            'end_time': result.get('end_time'),
            'total_vulnerabilities': result.get('total_vulnerabilities'),
            'status': result.get('scan_status'),
        })
    
    return jsonify({
        'scans': scans,
        'total': len(scans),
    }), 200

# ==================== Error Handlers ====================

@app.errorhandler(404)
def not_found(error):
    """معالج الأخطاء 404"""
    return jsonify({'error': 'Not found'}), 404

@app.errorhandler(500)
def internal_error(error):
    """معالج الأخطاء 500"""
    return jsonify({'error': 'Internal server error'}), 500

# ==================== Main ====================

if __name__ == '__main__':
    port = int(os.getenv('PORT', 5000))
    debug = os.getenv('DEBUG', 'False') == 'True'
    
    print(f"""
    ╔════════════════════════════════════════════╗
    ║   VulnScan Pro - API Server                ║
    ║   Advanced Vulnerability Intelligence      ║
    ╚════════════════════════════════════════════╝
    
    🚀 Server running on http://localhost:{port}
    📊 API Documentation: http://localhost:{port}/api/docs
    🔍 Health Check: http://localhost:{port}/api/health
    """)
    
    app.run(host='0.0.0.0', port=port, debug=debug)
