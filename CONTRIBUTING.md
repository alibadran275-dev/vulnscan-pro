# 🤝 دليل المساهمة في VulnScan Pro

شكراً لاهتمامك بالمساهمة في VulnScan Pro! هذا الدليل سيساعدك على البدء.

## 📋 قبل البدء

### المتطلبات
- Python 3.8+
- Git
- فهم أساسي للأمن السيبراني
- معرفة بـ Flask و REST APIs

### الإعداد المحلي

```bash
# استنساخ المستودع
git clone https://github.com/alibadran275-dev/vulnscan-pro.git
cd vulnscan-pro

# إنشاء بيئة افتراضية
python -m venv venv
source venv/bin/activate  # على Windows: venv\Scripts\activate

# تثبيت المكتبات
pip install -r backend/requirements.txt
pip install -r backend/requirements-dev.txt  # للتطوير

# إعداد متغيرات البيئة
cp .env.example .env
# عدّل .env بقيمك الخاصة
```

## 🔄 عملية المساهمة

### 1. إنشاء Issue
قبل البدء بالعمل، يرجى:
- البحث عن Issues الموجودة لتجنب التكرار
- فتح Issue جديد بوضوح المشكلة أو الميزة المطلوبة
- استخدام القوالب المتوفرة

### 2. إنشاء Fork
```bash
# على GitHub، انقر على "Fork"
git clone https://github.com/YOUR_USERNAME/vulnscan-pro.git
cd vulnscan-pro
git remote add upstream https://github.com/alibadran275-dev/vulnscan-pro.git
```

### 3. إنشاء فرع
```bash
# تحديث الفرع الرئيسي
git fetch upstream
git checkout master
git merge upstream/master

# إنشاء فرع جديد
git checkout -b feature/your-feature-name
# أو للإصلاحات:
git checkout -b fix/your-bug-fix-name
```

### 4. إجراء التغييرات
- اتبع معايير الكود (انظر أدناه)
- اكتب اختبارات للميزات الجديدة
- حدّث التوثيق إن لزم الأمر

### 5. الاختبار
```bash
# تشغيل الاختبارات
pytest tests/

# فحص الكود
flake8 backend/
black --check backend/

# فحص الأمان
bandit -r backend/
```

### 6. Commit والـ Push
```bash
# Commit مع رسالة واضحة
git commit -m "feat: add behavioral prediction for XSS"
# أو
git commit -m "fix: resolve SQL injection detection issue"

# Push إلى فرعك
git push origin feature/your-feature-name
```

### 7. فتح Pull Request
- اذهب إلى GitHub
- انقر على "New Pull Request"
- اختر فرعك
- املأ القالب بشكل كامل
- اطلب مراجعة من المشرفين

## 📝 معايير الكود

### Python
```python
# استخدم Black للتنسيق
black backend/

# اتبع PEP 8
# استخدم Type Hints
def predict_vulnerabilities(code: str) -> List[Dict]:
    """
    التنبؤ بالثغرات المحتملة.
    
    Args:
        code: الكود المراد تحليله
        
    Returns:
        قائمة التنبؤات
    """
    pass

# اكتب docstrings واضحة
# استخدم logging بدل print
import logging
logger = logging.getLogger(__name__)
logger.info("Starting vulnerability scan")
```

### Commit Messages
اتبع Conventional Commits:
```
feat: add new feature
fix: fix a bug
docs: update documentation
style: format code
refactor: refactor code
test: add tests
chore: update dependencies
```

### التعليقات
```python
# ✅ جيد
# فحص SQL Injection باستخدام 8 حمولات اختبارية
def check_sql_injection(url: str) -> List[Vulnerability]:
    pass

# ❌ سيء
# هذا يفحص SQL
def check_sql(url):
    pass
```

## 🧪 الاختبارات

### كتابة اختبارات
```python
# tests/test_vulnerability_scanner.py
import pytest
from backend.vulnerability_scanner import VulnerabilityScanner

class TestVulnerabilityScanner:
    def setup_method(self):
        self.scanner = VulnerabilityScanner()
    
    def test_sql_injection_detection(self):
        """اختبار كشف SQL Injection"""
        url = "http://example.com/?id=1' OR '1'='1"
        result = self.scanner.check_sql_injection(url)
        assert result is not None
        assert result.severity == "CRITICAL"
    
    def test_xss_detection(self):
        """اختبار كشف XSS"""
        url = "http://example.com/?name=<script>alert('xss')</script>"
        result = self.scanner.check_xss(url)
        assert result is not None
```

### تشغيل الاختبارات
```bash
# تشغيل جميع الاختبارات
pytest

# تشغيل اختبار محدد
pytest tests/test_vulnerability_scanner.py::TestVulnerabilityScanner::test_sql_injection_detection

# مع التغطية
pytest --cov=backend tests/
```

## 📚 التوثيق

### تحديث README
إذا أضفت ميزة جديدة:
```markdown
### اسم الميزة
وصف قصير للميزة.

```python
# مثال الاستخدام
```
```

### تحديث docstrings
```python
def new_function(param1: str, param2: int) -> bool:
    """
    وصف قصير للدالة.
    
    وصف طويل إذا لزم الأمر.
    
    Args:
        param1: وصف المعامل الأول
        param2: وصف المعامل الثاني
        
    Returns:
        وصف القيمة المرجعة
        
    Raises:
        ValueError: إذا كان param1 فارغاً
        
    Example:
        >>> new_function("test", 42)
        True
    """
    pass
```

## 🐛 الإبلاغ عن الأخطاء

### قالب Issue
```markdown
## الوصف
وصف واضح للمشكلة.

## خطوات إعادة الإنتاج
1. ...
2. ...
3. ...

## النتيجة المتوقعة
ماذا يجب أن يحدث

## النتيجة الفعلية
ماذا حدث بالفعل

## البيئة
- نسخة Python: 3.9
- نظام التشغيل: Ubuntu 20.04
- نسخة VulnScan Pro: 1.0.0

## لقطات شاشة (إن أمكن)
```

## 🎯 أولويات المساهمة

### عالية الأولوية
- إصلاح الأخطاء الأمنية
- تحسين الأداء
- إضافة اختبارات

### متوسطة الأولوية
- ميزات جديدة
- تحسين التوثيق
- تحسين تجربة المستخدم

### منخفضة الأولوية
- تحسينات جمالية
- تحديثات المكتبات

## 💬 الاتصال

- **Discord:** [انضم إلى السيرفر](https://discord.gg/vulnscan-pro)
- **Email:** dev@vulnscan-pro.com
- **Issues:** استخدم GitHub Issues للأسئلة التقنية

## 📋 قائمة التحقق قبل الـ PR

- [ ] تم اختبار الكود محلياً
- [ ] تم تشغيل الاختبارات بنجاح
- [ ] تم تحديث التوثيق
- [ ] تم اتباع معايير الكود
- [ ] لا توجد أخطاء أمنية
- [ ] الرسالة واضحة ومفيدة

## 🎓 موارد مفيدة

- [Python Style Guide (PEP 8)](https://pep8.org/)
- [Conventional Commits](https://www.conventionalcommits.org/)
- [Flask Documentation](https://flask.palletsprojects.com/)
- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

## 📄 الترخيص

بالمساهمة، أنت توافق على أن مساهمتك ستكون تحت نفس ترخيص المشروع (Proprietary License).

---

شكراً لمساهمتك! 🙏

**© 2026 VulnScan Pro. جميع الحقوق محفوظة.**
