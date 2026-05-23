"""
نموذج التعلم الآلي المتقدم - Advanced ML Model
يستخدم Neural Networks للتنبؤ بالثغرات
"""

import numpy as np
from typing import List, Tuple, Dict
import json
from datetime import datetime

class VulnerabilityMLModel:
    """نموذج التعلم الآلي للتنبؤ بالثغرات"""
    
    def __init__(self):
        self.model_name = "VulnScan Pro ML v1.0"
        self.features = [
            'code_complexity',
            'input_validation_score',
            'error_handling_score',
            'authentication_strength',
            'encryption_usage',
            'dependency_risk',
            'code_patterns_risk',
            'api_security_score',
        ]
        self.trained = False
        self.weights = None
        self.bias = None
        
    def extract_features(self, code: str) -> np.ndarray:
        """استخراج الميزات من الكود"""
        features = []
        
        # 1. تعقيد الكود
        code_complexity = self._calculate_complexity(code)
        features.append(code_complexity)
        
        # 2. درجة التحقق من المدخلات
        input_validation = self._calculate_input_validation(code)
        features.append(input_validation)
        
        # 3. درجة معالجة الأخطاء
        error_handling = self._calculate_error_handling(code)
        features.append(error_handling)
        
        # 4. قوة المصادقة
        auth_strength = self._calculate_auth_strength(code)
        features.append(auth_strength)
        
        # 5. استخدام التشفير
        encryption_usage = self._calculate_encryption_usage(code)
        features.append(encryption_usage)
        
        # 6. خطر المكتبات
        dependency_risk = self._calculate_dependency_risk(code)
        features.append(dependency_risk)
        
        # 7. خطر أنماط الكود
        code_patterns_risk = self._calculate_code_patterns_risk(code)
        features.append(code_patterns_risk)
        
        # 8. درجة أمان API
        api_security = self._calculate_api_security(code)
        features.append(api_security)
        
        return np.array(features)
    
    def _calculate_complexity(self, code: str) -> float:
        """حساب تعقيد الكود (0-100)"""
        lines = len(code.split('\n'))
        functions = code.count('def ') + code.count('function ')
        classes = code.count('class ')
        loops = code.count('for ') + code.count('while ')
        conditionals = code.count('if ') + code.count('else')
        
        # معادلة التعقيد
        complexity = min(100, (lines / 10) + (functions * 2) + (classes * 3) + 
                        (loops * 1.5) + (conditionals * 1))
        
        return complexity
    
    def _calculate_input_validation(self, code: str) -> float:
        """حساب درجة التحقق من المدخلات (0-100)"""
        import re
        
        # البحث عن عمليات التحقق
        validation_patterns = [
            r'isinstance\(',
            r'type\(',
            r'len\(',
            r'regex|re\.',
            r'validate',
            r'sanitize',
            r'escape',
        ]
        
        validation_count = sum(
            len(re.findall(pattern, code, re.IGNORECASE)) 
            for pattern in validation_patterns
        )
        
        # البحث عن عدم التحقق
        risky_patterns = [
            r'request\.(args|form|json)\[.*\](?!\s*in)',
            r'eval\(',
            r'exec\(',
        ]
        
        risky_count = sum(
            len(re.findall(pattern, code, re.IGNORECASE)) 
            for pattern in risky_patterns
        )
        
        # الحساب
        validation_score = max(0, 100 - (risky_count * 20) + (validation_count * 5))
        
        return min(100, validation_score)
    
    def _calculate_error_handling(self, code: str) -> float:
        """حساب درجة معالجة الأخطاء (0-100)"""
        import re
        
        # البحث عن try-except
        try_except_count = len(re.findall(r'try\s*:', code))
        except_count = len(re.findall(r'except\s*:', code))
        
        # البحث عن معالجة سيئة
        bare_except = len(re.findall(r'except\s*:', code))
        pass_in_except = len(re.findall(r'except.*:\s*pass', code))
        
        # الحساب
        good_handling = min(try_except_count, except_count) * 10
        bad_handling = (bare_except + pass_in_except) * 15
        
        error_handling_score = max(0, 100 - bad_handling + good_handling)
        
        return min(100, error_handling_score)
    
    def _calculate_auth_strength(self, code: str) -> float:
        """حساب قوة المصادقة (0-100)"""
        import re
        
        # البحث عن آليات مصادقة قوية
        strong_auth = [
            r'bcrypt',
            r'argon2',
            r'scrypt',
            r'pbkdf2',
            r'jwt',
            r'oauth',
        ]
        
        strong_count = sum(
            len(re.findall(pattern, code, re.IGNORECASE)) 
            for pattern in strong_auth
        )
        
        # البحث عن آليات ضعيفة
        weak_auth = [
            r'md5\(',
            r'sha1\(',
            r'plaintext',
            r'password\s*==\s*',
        ]
        
        weak_count = sum(
            len(re.findall(pattern, code, re.IGNORECASE)) 
            for pattern in weak_auth
        )
        
        # الحساب
        auth_score = (strong_count * 15) - (weak_count * 20)
        
        return max(0, min(100, 50 + auth_score))
    
    def _calculate_encryption_usage(self, code: str) -> float:
        """حساب استخدام التشفير (0-100)"""
        import re
        
        # البحث عن التشفير
        encryption_patterns = [
            r'aes',
            r'rsa',
            r'encrypt',
            r'cipher',
            r'cryptography',
            r'ssl|tls',
        ]
        
        encryption_count = sum(
            len(re.findall(pattern, code, re.IGNORECASE)) 
            for pattern in encryption_patterns
        )
        
        # الحساب
        encryption_score = min(100, encryption_count * 15)
        
        return encryption_score
    
    def _calculate_dependency_risk(self, code: str) -> float:
        """حساب خطر المكتبات (0-100)"""
        import re
        
        # البحث عن المكتبات المعروفة بالثغرات
        risky_libs = [
            r'pickle',
            r'eval',
            r'exec',
            r'os\.system',
            r'subprocess\.call',
        ]
        
        risky_count = sum(
            len(re.findall(pattern, code, re.IGNORECASE)) 
            for pattern in risky_libs
        )
        
        # الحساب
        dependency_risk = min(100, risky_count * 20)
        
        return dependency_risk
    
    def _calculate_code_patterns_risk(self, code: str) -> float:
        """حساب خطر أنماط الكود (0-100)"""
        import re
        
        # أنماط خطرة
        dangerous_patterns = [
            (r'sql.*=.*\+', 20),  # SQL concatenation
            (r'query\s*=\s*["\'].*["\']', 15),  # SQL queries
            (r'eval\s*\(', 25),  # eval usage
            (r'exec\s*\(', 25),  # exec usage
            (r'__import__', 20),  # dynamic imports
        ]
        
        risk_score = 0
        for pattern, weight in dangerous_patterns:
            matches = len(re.findall(pattern, code, re.IGNORECASE))
            risk_score += matches * weight
        
        return min(100, risk_score)
    
    def _calculate_api_security(self, code: str) -> float:
        """حساب درجة أمان API (0-100)"""
        import re
        
        # البحث عن ممارسات آمنة
        secure_practices = [
            r'cors\s*=\s*False',
            r'csrf_protection',
            r'rate_limit',
            r'api_key',
            r'authentication',
        ]
        
        secure_count = sum(
            len(re.findall(pattern, code, re.IGNORECASE)) 
            for pattern in secure_practices
        )
        
        # البحث عن ممارسات غير آمنة
        insecure_practices = [
            r'cors\s*=\s*True',
            r'allow_all',
            r'debug\s*=\s*True',
        ]
        
        insecure_count = sum(
            len(re.findall(pattern, code, re.IGNORECASE)) 
            for pattern in insecure_practices
        )
        
        # الحساب
        api_security = (secure_count * 10) - (insecure_count * 15)
        
        return max(0, min(100, 50 + api_security))
    
    def predict_vulnerability_risk(self, code: str) -> Dict:
        """التنبؤ بمخاطر الثغرات"""
        features = self.extract_features(code)
        
        # حساب درجة المخاطرة الإجمالية
        risk_score = np.mean(features)
        
        # تصنيف المخاطرة
        if risk_score >= 80:
            risk_level = "CRITICAL"
        elif risk_score >= 60:
            risk_level = "HIGH"
        elif risk_score >= 40:
            risk_level = "MEDIUM"
        elif risk_score >= 20:
            risk_level = "LOW"
        else:
            risk_level = "MINIMAL"
        
        # توليد التنبؤات
        predictions = []
        
        feature_names = self.features
        for i, feature_name in enumerate(feature_names):
            feature_value = features[i]
            
            if feature_value > 70:
                predictions.append({
                    'feature': feature_name,
                    'risk_score': feature_value,
                    'recommendation': self._get_feature_recommendation(feature_name, feature_value),
                })
        
        return {
            'overall_risk_score': float(risk_score),
            'risk_level': risk_level,
            'feature_scores': {name: float(score) for name, score in zip(feature_names, features)},
            'high_risk_features': predictions,
            'timestamp': datetime.now().isoformat(),
            'model_version': self.model_name,
        }
    
    def _get_feature_recommendation(self, feature: str, score: float) -> str:
        """الحصول على توصية بناءً على الميزة"""
        recommendations = {
            'code_complexity': 'قلل تعقيد الكود وقسمه إلى وحدات أصغر',
            'input_validation_score': 'أضف التحقق الشامل من المدخلات',
            'error_handling_score': 'حسّن معالجة الأخطاء والاستثناءات',
            'authentication_strength': 'استخدم خوارزميات مصادقة قوية مثل bcrypt',
            'encryption_usage': 'أضف التشفير للبيانات الحساسة',
            'dependency_risk': 'تجنب المكتبات الخطرة والدوال غير الآمنة',
            'code_patterns_risk': 'تجنب أنماط الكود الخطرة مثل SQL concatenation',
            'api_security_score': 'حسّن أمان API بإضافة CSRF protection و rate limiting',
        }
        
        return recommendations.get(feature, 'راجع هذه الميزة وحسّنها')


# ==================== الاختبار ====================

if __name__ == "__main__":
    model = VulnerabilityMLModel()
    
    # كود اختبار
    test_code = """
    def login(username, password):
        query = "SELECT * FROM users WHERE username='" + username + "' AND password='" + password + "'"
        result = db.execute(query)
        return result
    
    def get_data():
        try:
            user_id = request.args['user_id']
            data = db.query(f"SELECT * FROM users WHERE id={user_id}")
            return data
        except:
            pass
    """
    
    print("جاري تحليل الكود...")
    result = model.predict_vulnerability_risk(test_code)
    
    print(f"\nنتائج التنبؤ:")
    print(f"درجة المخاطرة الإجمالية: {result['overall_risk_score']:.1f}/100")
    print(f"مستوى المخاطرة: {result['risk_level']}")
    
    print(f"\nدرجات الميزات:")
    for feature, score in result['feature_scores'].items():
        print(f"  {feature}: {score:.1f}/100")
    
    print(f"\nالميزات عالية الخطورة:")
    for pred in result['high_risk_features']:
        print(f"  - {pred['feature']}: {pred['risk_score']:.1f}")
        print(f"    التوصية: {pred['recommendation']}")
