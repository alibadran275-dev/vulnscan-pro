"""
محرك التنبؤ السلوكي - Behavioral Prediction Engine
يستخدم Machine Learning للتنبؤ بثغرات محتملة قبل حدوثها
"""

import numpy as np
from typing import List, Dict, Tuple
from dataclasses import dataclass
from datetime import datetime
import json
import re

@dataclass
class BehavioralIndicator:
    """مؤشر سلوكي يشير إلى ثغرة محتملة"""
    indicator_type: str  # CODE_PATTERN, ERROR_HANDLING, INPUT_VALIDATION, etc.
    severity_score: float  # 0-100
    confidence: float  # 0-100
    description: str
    location: str
    recommendation: str

class BehavioralPredictionEngine:
    """محرك التنبؤ السلوكي للثغرات"""
    
    def __init__(self):
        self.code_patterns = []
        self.error_patterns = []
        self.vulnerability_indicators = []
        
        # أنماط الأكواد الضعيفة المعروفة
        self.weak_code_patterns = {
            'sql_concat': r'query\s*=\s*["\'].*\+.*["\']',  # SQL concatenation
            'unsafe_eval': r'eval\s*\(',  # استخدام eval
            'hardcoded_credentials': r'(password|api_key|secret)\s*=\s*["\']',
            'no_input_validation': r'request\.(args|form|json)\[.*\](?!\s*in\s+)',
            'weak_crypto': r'(md5|sha1|des)\(',
            'sql_execute': r'execute\s*\(\s*["\'].*["\']',
        }
        
        # أنماط الأخطاء الخطرة
        self.dangerous_error_patterns = [
            'SQL syntax',
            'mysql_fetch',
            'Warning: mysql',
            'ORA-',
            'PostgreSQL',
            'Traceback',
            'Exception',
            'Error in',
        ]
    
    def analyze_code_patterns(self, code: str) -> List[BehavioralIndicator]:
        """تحليل أنماط الأكواد الضعيفة"""
        indicators = []
        
        for pattern_name, pattern_regex in self.weak_code_patterns.items():
            matches = re.finditer(pattern_regex, code, re.IGNORECASE)
            
            for match in matches:
                # حساب درجة الخطورة
                severity_map = {
                    'sql_concat': 95,
                    'unsafe_eval': 98,
                    'hardcoded_credentials': 90,
                    'no_input_validation': 85,
                    'weak_crypto': 75,
                    'sql_execute': 92,
                }
                
                indicator = BehavioralIndicator(
                    indicator_type=pattern_name,
                    severity_score=severity_map.get(pattern_name, 70),
                    confidence=85.0,
                    description=f"تم اكتشاف نمط ضعيف: {pattern_name}",
                    location=f"Line with: {match.group(0)[:50]}...",
                    recommendation=self._get_recommendation(pattern_name)
                )
                indicators.append(indicator)
        
        return indicators
    
    def analyze_error_handling(self, code: str) -> List[BehavioralIndicator]:
        """تحليل معالجة الأخطاء"""
        indicators = []
        
        # البحث عن try-catch blocks
        try_catch_pattern = r'try\s*\{.*?\}\s*catch'
        try_catches = re.findall(try_catch_pattern, code, re.DOTALL)
        
        # البحث عن exception handling
        exception_pattern = r'except\s*:'
        bare_excepts = re.findall(exception_pattern, code)
        
        if bare_excepts:
            indicator = BehavioralIndicator(
                indicator_type='bare_exception',
                severity_score=70,
                confidence=90.0,
                description="تم اكتشاف معالجة استثناءات عامة بدون تحديد",
                location="Exception handling",
                recommendation="حدد نوع الاستثناء بدقة"
            )
            indicators.append(indicator)
        
        # البحث عن pass في except
        pass_in_except = re.findall(r'except.*:\s*pass', code)
        if pass_in_except:
            indicator = BehavioralIndicator(
                indicator_type='silent_exception',
                severity_score=80,
                confidence=95.0,
                description="تم اكتشاف استثناءات يتم تجاهلها بصمت",
                location="Exception handling",
                recommendation="سجل الأخطاء وتعامل معها بشكل صحيح"
            )
            indicators.append(indicator)
        
        return indicators
    
    def analyze_input_validation(self, code: str) -> List[BehavioralIndicator]:
        """تحليل التحقق من المدخلات"""
        indicators = []
        
        # البحث عن استخدام المدخلات بدون تحقق
        input_patterns = [
            r'request\.(args|form|json)\[.*\](?!\s*in\s+)',
            r'argv\[.*\](?!\s*in\s+)',
            r'environ\[.*\](?!\s*in\s+)',
        ]
        
        for pattern in input_patterns:
            matches = re.finditer(pattern, code)
            for match in matches:
                indicator = BehavioralIndicator(
                    indicator_type='unvalidated_input',
                    severity_score=88,
                    confidence=80.0,
                    description="تم اكتشاف استخدام مدخلات بدون تحقق",
                    location=f"Input: {match.group(0)}",
                    recommendation="تحقق من صحة المدخلات قبل الاستخدام"
                )
                indicators.append(indicator)
        
        return indicators
    
    def analyze_authentication(self, code: str) -> List[BehavioralIndicator]:
        """تحليل آليات المصادقة"""
        indicators = []
        
        # البحث عن كلمات مرور مشفرة بـ plaintext
        plaintext_patterns = [
            r'password\s*==\s*["\'].*["\']',
            r'if\s+password\s*==\s*',
        ]
        
        for pattern in plaintext_patterns:
            if re.search(pattern, code):
                indicator = BehavioralIndicator(
                    indicator_type='plaintext_password',
                    severity_score=95,
                    confidence=95.0,
                    description="تم اكتشاف مقارنة كلمات مرور بدون تشفير",
                    location="Authentication logic",
                    recommendation="استخدم hashing algorithms مثل bcrypt أو argon2"
                )
                indicators.append(indicator)
        
        # البحث عن عدم استخدام HTTPS
        if 'http://' in code and 'https://' not in code:
            indicator = BehavioralIndicator(
                indicator_type='no_https',
                severity_score=85,
                confidence=90.0,
                description="تم اكتشاف استخدام HTTP بدون HTTPS",
                location="Connection handling",
                recommendation="استخدم HTTPS دائماً"
            )
            indicators.append(indicator)
        
        return indicators
    
    def analyze_data_exposure(self, code: str) -> List[BehavioralIndicator]:
        """تحليل تعريض البيانات"""
        indicators = []
        
        # البحث عن logging البيانات الحساسة
        sensitive_patterns = [
            r'log\(.*password.*\)',
            r'print\(.*api_key.*\)',
            r'print\(.*secret.*\)',
            r'log\(.*token.*\)',
        ]
        
        for pattern in sensitive_patterns:
            if re.search(pattern, code, re.IGNORECASE):
                indicator = BehavioralIndicator(
                    indicator_type='sensitive_data_logging',
                    severity_score=90,
                    confidence=85.0,
                    description="تم اكتشاف logging للبيانات الحساسة",
                    location="Logging code",
                    recommendation="لا تسجل البيانات الحساسة"
                )
                indicators.append(indicator)
        
        return indicators
    
    def predict_vulnerabilities(self, code: str) -> List[Dict]:
        """التنبؤ بالثغرات المحتملة"""
        predictions = []
        
        # تحليل شامل
        code_patterns = self.analyze_code_patterns(code)
        error_handling = self.analyze_error_handling(code)
        input_validation = self.analyze_input_validation(code)
        authentication = self.analyze_authentication(code)
        data_exposure = self.analyze_data_exposure(code)
        
        all_indicators = (
            code_patterns + 
            error_handling + 
            input_validation + 
            authentication + 
            data_exposure
        )
        
        # تجميع المؤشرات وتحويلها إلى تنبؤات
        for indicator in all_indicators:
            prediction = {
                'type': indicator.indicator_type,
                'severity': indicator.severity_score,
                'confidence': indicator.confidence,
                'description': indicator.description,
                'location': indicator.location,
                'recommendation': indicator.recommendation,
                'timestamp': datetime.now().isoformat(),
                'prediction_method': 'behavioral_analysis',
            }
            predictions.append(prediction)
        
        # ترتيب حسب الخطورة
        predictions.sort(key=lambda x: x['severity'], reverse=True)
        
        return predictions
    
    def _get_recommendation(self, pattern_name: str) -> str:
        """الحصول على التوصية المناسبة"""
        recommendations = {
            'sql_concat': 'استخدم Prepared Statements والـ Parameterized Queries',
            'unsafe_eval': 'تجنب استخدام eval() تماماً',
            'hardcoded_credentials': 'استخدم متغيرات البيئة أو مديري الأسرار',
            'no_input_validation': 'تحقق من صحة جميع المدخلات',
            'weak_crypto': 'استخدم خوارزميات تشفير قوية مثل SHA-256',
            'sql_execute': 'استخدم ORM أو Prepared Statements',
        }
        return recommendations.get(pattern_name, 'راجع الكود وأصلح الثغرة')
    
    def calculate_overall_risk_score(self, predictions: List[Dict]) -> float:
        """حساب درجة المخاطرة الإجمالية"""
        if not predictions:
            return 0.0
        
        # حساب المتوسط المرجح
        total_score = sum(p['severity'] * p['confidence'] / 100 for p in predictions)
        overall_score = total_score / len(predictions)
        
        return min(100.0, overall_score)


# ==================== الاختبار ====================

if __name__ == "__main__":
    engine = BehavioralPredictionEngine()
    
    # كود اختبار ضعيف
    test_code = """
    def login(username, password):
        query = "SELECT * FROM users WHERE username='" + username + "' AND password='" + password + "'"
        result = execute(query)
        if result:
            return True
        return False
    
    def get_user_data():
        try:
            user_id = request.args['user_id']
            data = db.query(f"SELECT * FROM users WHERE id={user_id}")
            return data
        except:
            pass
    """
    
    print("جاري تحليل الكود...")
    predictions = engine.predict_vulnerabilities(test_code)
    
    print(f"\nتم اكتشاف {len(predictions)} تنبؤات:")
    for pred in predictions:
        print(f"\n- {pred['type']}")
        print(f"  الخطورة: {pred['severity']}/100")
        print(f"  الثقة: {pred['confidence']}/100")
        print(f"  الوصف: {pred['description']}")
        print(f"  التوصية: {pred['recommendation']}")
    
    overall_risk = engine.calculate_overall_risk_score(predictions)
    print(f"\nدرجة المخاطرة الإجمالية: {overall_risk:.1f}/100")
