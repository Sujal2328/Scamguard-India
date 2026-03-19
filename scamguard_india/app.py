"""
ScamGuard India - AI Cyber Complaint & Fraud Evidence Assistant
Main Flask Application
"""

from flask import Flask, request, jsonify, render_template, send_from_directory
import os
import json
import re
import base64
from datetime import datetime
from io import BytesIO

# Try importing optional OCR library
try:
    import pytesseract
    from PIL import Image
    pytesseract.pytesseract.tesseract_cmd = r'C:\Program Files\Tesseract-OCR\tesseract.exe'
    OCR_AVAILABLE = True
except ImportError:
    OCR_AVAILABLE = False

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max upload
app.config['UPLOAD_FOLDER'] = 'static/uploads'

# ─────────────────────────────────────────────
#  FRAUD DETECTION ENGINE
# ─────────────────────────────────────────────

class ScamDetector:
    """Core NLP + Pattern-based fraud detection engine."""

    # Indian UPI ID pattern
    UPI_PATTERN = re.compile(
        r'\b[\w.\-+]+@(?:okaxis|oksbi|okicici|okhdfcbank|ybl|ibl|axl|'
        r'upi|paytm|gpay|phonepe|airtel|jio|kotak|indus|federal|'
        r'sbi|hdfc|icici|axis|pnb|bob|canara|boi|union|idbi|'
        r'oksbi|okaxis|okicici|okhdfcbank|'
        r'[a-z]+)\b',
        re.IGNORECASE
    )

    # Indian mobile numbers
    PHONE_PATTERN = re.compile(
        r'(?:(?:\+91|91|0)[\s\-]?)?'
        r'(?:[6-9]\d{9})\b'
    )

    # Suspicious URLs
    URL_PATTERN = re.compile(
        r'https?://[^\s<>"{}|\\^`\[\]]+|'
        r'www\.[^\s<>"{}|\\^`\[\]]+|'
        r'bit\.ly/[^\s]+|'
        r'tinyurl\.com/[^\s]+',
        re.IGNORECASE
    )

    # Bank account numbers (9-18 digits)
    ACCOUNT_PATTERN = re.compile(r'\b\d{9,18}\b')

    # IFSC codes
    IFSC_PATTERN = re.compile(r'\b[A-Z]{4}0[A-Z0-9]{6}\b')

    # OTP mentions
    OTP_PATTERN = re.compile(r'\b(?:OTP|one.time.password|verification\s+code)\b', re.IGNORECASE)

    # High-risk scam keywords mapped to categories
    SCAM_KEYWORDS = {
        "lottery_prize": [
            "you have won", "congratulations you've won", "prize money",
            "lottery winner", "lucky draw", "claim your reward", "you are selected",
            "bumper prize", "jackpot winner", "lucky winner"
        ],
        "kyc_fraud": [
            "kyc update", "kyc expired", "kyc verification pending",
            "account will be blocked", "update kyc immediately",
            "your account suspended", "complete kyc now", "kyc not done"
        ],
        "bank_fraud": [
            "your account will be blocked", "suspicious activity detected",
            "verify your account", "click here to verify", "bank alert",
            "unauthorized transaction", "transaction failed verify",
            "debit card blocked", "credit card suspended"
        ],
        "job_fraud": [
            "work from home", "earn from home", "part time job",
            "earn 5000 daily", "earn lakhs", "data entry job",
            "no experience required", "immediate joining", "registration fee"
        ],
        "loan_fraud": [
            "instant loan approved", "loan without documents",
            "pre-approved loan", "processing fee", "advance fee",
            "loan approved call now", "low interest loan"
        ],
        "investment_fraud": [
            "guaranteed returns", "double your money", "triple returns",
            "crypto investment", "forex trading profit", "100% profit",
            "risk free investment", "mlm", "ponzi"
        ],
        "impersonation": [
            "narcotics control bureau", "cybercrime department", "cci officer",
            "income tax department", "ed officer", "cbi officer",
            "your package is held", "customs clearance fee", "fir registered"
        ],
        "phishing": [
            "click the link", "verify now", "login immediately",
            "account compromised", "reset password urgent", "confirm details",
            "enter otp", "share otp", "never share otp"
        ],
        "urgency_pressure": [
            "urgent", "immediately", "within 24 hours", "last chance",
            "limited time", "act now", "do not delay", "final warning",
            "account will be closed", "legal action"
        ]
    }

    TRUSTED_DOMAINS = {
        "sbi.co.in", "hdfcbank.com", "icicibank.com", "axisbank.com",
        "pnbindia.in", "bankofbaroda.in", "gov.in", "nic.in",
        "npci.org.in", "rbi.org.in", "uidai.gov.in", "incometax.gov.in"
    }

    SUSPICIOUS_URL_SIGNALS = [
        "bit.ly", "tinyurl", "ow.ly", "t.co", "goo.gl",
        "login-", "-login", "verify-", "-verify", "secure-",
        "update-account", "kyc-", "-kyc", ".xyz", ".tk", ".ml",
        "free-", "prize-", "reward-", "claim-"
    ]

    def analyze(self, text: str) -> dict:
        """Run full fraud analysis on input text."""
        text_lower = text.lower()

        # Extract entities
        upi_ids = list(set(self.UPI_PATTERN.findall(text)))
        phones = list(set(self._clean_phones(self.PHONE_PATTERN.findall(text))))
        urls = list(set(self.URL_PATTERN.findall(text)))
        accounts = list(set(self._filter_accounts(self.ACCOUNT_PATTERN.findall(text))))
        ifsc_codes = list(set(self.IFSC_PATTERN.findall(text)))
        has_otp_mention = bool(self.OTP_PATTERN.search(text))

        # Detect scam categories
        triggered_categories = {}
        for category, keywords in self.SCAM_KEYWORDS.items():
            hits = [kw for kw in keywords if kw in text_lower]
            if hits:
                triggered_categories[category] = hits

        # Suspicious URL check
        suspicious_urls = []
        safe_urls = []
        for url in urls:
            url_lower = url.lower()
            is_trusted = any(td in url_lower for td in self.TRUSTED_DOMAINS)
            is_suspicious = any(sig in url_lower for sig in self.SUSPICIOUS_URL_SIGNALS)
            if is_suspicious and not is_trusted:
                suspicious_urls.append(url)
            elif is_trusted:
                safe_urls.append(url)
            else:
                suspicious_urls.append(url)  # unknown = suspicious by default

        # Calculate fraud risk score
        score_data = self._calculate_score(
            triggered_categories, upi_ids, phones, suspicious_urls,
            accounts, ifsc_codes, has_otp_mention, text
        )

        return {
            "entities": {
                "upi_ids": upi_ids,
                "phone_numbers": phones,
                "urls": {"suspicious": suspicious_urls, "safe": safe_urls},
                "bank_accounts": accounts,
                "ifsc_codes": ifsc_codes,
                "otp_mentioned": has_otp_mention
            },
            "scam_categories": triggered_categories,
            "risk_score": score_data["score"],
            "risk_level": score_data["level"],
            "risk_color": score_data["color"],
            "risk_factors": score_data["factors"],
            "complaint_type": self._determine_complaint_type(triggered_categories),
            "next_steps": self._get_next_steps(triggered_categories, score_data["level"]),
            "complaint_summary": self._generate_complaint(
                text, triggered_categories, upi_ids, phones,
                suspicious_urls, accounts, score_data
            ),
            "applicable_laws": self._get_applicable_laws(triggered_categories),
            "analysis_timestamp": datetime.now().strftime("%d %b %Y, %I:%M %p")
        }

    def _clean_phones(self, phones):
        """Normalize and deduplicate phone numbers."""
        cleaned = []
        for p in phones:
            digits = re.sub(r'\D', '', p)
            if digits.startswith('91') and len(digits) == 12:
                digits = digits[2:]
            elif digits.startswith('0') and len(digits) == 11:
                digits = digits[1:]
            if len(digits) == 10 and digits[0] in '6789':
                cleaned.append(digits)
        return cleaned

    def _filter_accounts(self, accounts):
        """Filter out obvious non-account numbers."""
        return [a for a in accounts if 9 <= len(a) <= 18 and not a.startswith('0')]

    def _calculate_score(self, categories, upi_ids, phones, susp_urls,
                         accounts, ifsc, otp, text):
        score = 0
        factors = []

        cat_weights = {
            "impersonation": 30, "bank_fraud": 25, "phishing": 25,
            "kyc_fraud": 22, "loan_fraud": 20, "investment_fraud": 20,
            "lottery_prize": 18, "job_fraud": 15, "urgency_pressure": 12
        }

        for cat, hits in categories.items():
            weight = cat_weights.get(cat, 10)
            score += weight
            label = cat.replace("_", " ").title()
            factors.append(f"{label} indicators found ({len(hits)} signal{'s' if len(hits)>1 else ''})")

        if upi_ids:
            score += 15
            factors.append(f"{len(upi_ids)} UPI ID(s) detected — possible payment trap")

        if susp_urls:
            score += 20
            factors.append(f"{len(susp_urls)} suspicious URL(s) detected")

        if otp:
            score += 20
            factors.append("OTP solicitation detected — classic phishing signal")

        if accounts:
            score += 10
            factors.append(f"{len(accounts)} bank account number(s) found")

        if phones:
            score += 8
            factors.append(f"{len(phones)} phone number(s) extracted")

        # Urgency language check
        urgency_words = ["urgent", "immediately", "24 hours", "final warning", "last chance"]
        urgency_count = sum(1 for w in urgency_words if w in text.lower())
        if urgency_count >= 2:
            score += 10
            factors.append("Multiple urgency/pressure phrases detected")

        score = min(score, 100)

        if score >= 75:
            level, color = "CRITICAL", "#FF2D55"
        elif score >= 50:
            level, color = "HIGH", "#FF6B35"
        elif score >= 25:
            level, color = "MEDIUM", "#FFB800"
        else:
            level, color = "LOW", "#34C759"

        return {"score": score, "level": level, "color": color, "factors": factors}

    def _determine_complaint_type(self, categories):
        priority_map = {
            "impersonation": "Impersonation / Digital Arrest Fraud",
            "bank_fraud": "Banking / Financial Fraud",
            "phishing": "Phishing / Credential Theft",
            "kyc_fraud": "KYC Fraud / Account Takeover",
            "loan_fraud": "Fraudulent Loan Offer",
            "investment_fraud": "Investment / Ponzi Fraud",
            "lottery_prize": "Lottery / Prize Fraud",
            "job_fraud": "Job / Work-from-Home Fraud",
            "urgency_pressure": "Psychological Pressure Fraud"
        }
        for cat in priority_map:
            if cat in categories:
                return priority_map[cat]
        return "General Cyber Fraud / Suspicious Communication"

    def _get_next_steps(self, categories, level):
        steps = []

        if level in ["CRITICAL", "HIGH"]:
            steps.append({
                "priority": "IMMEDIATE",
                "action": "Call 1930 (National Cyber Crime Helpline) NOW",
                "detail": "Available 24/7. Report the fraud immediately to freeze transactions."
            })
            steps.append({
                "priority": "IMMEDIATE",
                "action": "File complaint at cybercrime.gov.in",
                "detail": "National Cyber Crime Reporting Portal — mandatory for FIR registration."
            })
        
        if "bank_fraud" in categories or "kyc_fraud" in categories:
            steps.append({
                "priority": "URGENT",
                "action": "Contact your bank's fraud helpline immediately",
                "detail": "Block your cards/UPI and report unauthorized access. Ask for a transaction hold."
            })

        steps.append({
            "priority": "IMPORTANT",
            "action": "Preserve all evidence",
            "detail": "Take screenshots of all messages, calls, emails. Do NOT delete anything. Note dates and times."
        })
        steps.append({
            "priority": "IMPORTANT",
            "action": "Visit your nearest Cyber Police Station",
            "detail": "Carry printed complaint, screenshots, and transaction receipts for FIR registration."
        })
        steps.append({
            "priority": "ADVISORY",
            "action": "Change all passwords and enable 2FA",
            "detail": "Update banking apps, UPI PINs, and email passwords. Enable two-factor authentication."
        })
        steps.append({
            "priority": "ADVISORY",
            "action": "Warn your contacts",
            "detail": "Scammers may impersonate you to target others. Inform friends and family."
        })

        return steps

    def _generate_complaint(self, text, categories, upi_ids, phones, urls, accounts, score_data):
        complaint_type = self._determine_complaint_type(categories)
        now = datetime.now()
        entity_lines = []
        if upi_ids:
            entity_lines.append(f"UPI IDs involved: {', '.join(upi_ids)}")
        if phones:
            entity_lines.append(f"Suspect phone numbers: {', '.join(phones)}")
        if urls:
            entity_lines.append(f"Suspicious URLs: {', '.join(urls[:3])}")
        if accounts:
            entity_lines.append(f"Bank accounts mentioned: {', '.join(accounts[:3])}")

        categories_str = ", ".join(
            cat.replace("_", " ").title() for cat in categories.keys()
        ) if categories else "General Suspicious Activity"

        complaint = f"""CYBER CRIME COMPLAINT SUMMARY
Generated by ScamGuard India | {now.strftime('%d %B %Y, %I:%M %p')}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

COMPLAINT TYPE: {complaint_type}
FRAUD RISK SCORE: {score_data['score']}/100 ({score_data['level']} RISK)
FRAUD CATEGORIES DETECTED: {categories_str}

EVIDENCE SUMMARY:
{chr(10).join('• ' + line for line in entity_lines) if entity_lines else '• No specific financial identifiers detected in text'}

DESCRIPTION OF INCIDENT:
The complainant received a suspicious communication containing characteristics 
consistent with {complaint_type}. The AI analysis identified {len(categories)} 
fraud category indicator(s) with a risk score of {score_data['score']}/100.

The fraudulent communication contained the following red flags:
{chr(10).join('• ' + f for f in score_data['factors'][:5])}

ORIGINAL MESSAGE EXCERPT (first 500 chars):
"{text[:500]}{'...' if len(text) > 500 else ''}"

SUSPECT CONTACT DETAILS:
{chr(10).join('• ' + line for line in entity_lines) if entity_lines else '• None extracted'}

RELIEF SOUGHT:
1. Registration of FIR under IT Act 2000 and IPC sections
2. Freezing of suspect UPI IDs / bank accounts
3. Tracing and arrest of fraudsters
4. Recovery of defrauded amount (if applicable)

APPLICABLE SECTIONS:
{chr(10).join('• ' + law for law in self._get_applicable_laws(categories)[:5])}

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SUBMIT THIS COMPLAINT TO:
• Online: cybercrime.gov.in
• Helpline: 1930 (24x7)
• Nearest Cyber Police Station
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
This report was auto-generated by ScamGuard India AI.
It does NOT constitute legal advice. Please consult a legal professional.
"""
        return complaint

    def _get_applicable_laws(self, categories):
        laws = ["Section 66 IT Act 2000 — Computer related offences"]
        if "phishing" in categories or "kyc_fraud" in categories:
            laws.append("Section 66C IT Act — Identity theft")
            laws.append("Section 66D IT Act — Cheating by personation using computer")
        if "bank_fraud" in categories or "loan_fraud" in categories:
            laws.append("Section 420 IPC — Cheating and dishonestly inducing delivery of property")
            laws.append("Section 406 IPC — Criminal breach of trust")
        if "impersonation" in categories:
            laws.append("Section 419 IPC — Punishment for cheating by personation")
            laws.append("Section 170 IPC — Impersonating a public servant")
        if "investment_fraud" in categories:
            laws.append("Section 420 IPC — Cheating")
            laws.append("SEBI Act 1992 — Fraudulent securities trading")
        if "lottery_prize" in categories or "job_fraud" in categories:
            laws.append("Section 415/420 IPC — Cheating")
            laws.append("Prize Chits & Money Circulation Schemes (Banning) Act 1978")
        laws.append("Section 43 IT Act — Damage to computer / data")
        return list(dict.fromkeys(laws))  # deduplicate preserving order


# ─────────────────────────────────────────────
#  ROUTES
# ─────────────────────────────────────────────

detector = ScamDetector()


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/analyze/text', methods=['POST'])
def analyze_text():
    """Analyze plain text for fraud."""
    data = request.get_json()
    if not data or not data.get('text', '').strip():
        return jsonify({"error": "No text provided"}), 400
    
    text = data['text'].strip()
    if len(text) < 5:
        return jsonify({"error": "Text too short for analysis"}), 400

    result = detector.analyze(text)
    return jsonify(result)


@app.route('/analyze/image', methods=['POST'])
def analyze_image():
    """OCR + analyze image for fraud."""
    if not OCR_AVAILABLE:
        return jsonify({
            "error": "OCR not available",
            "detail": "pytesseract is not installed. Please install it and Tesseract OCR engine.",
            "install_cmd": "pip install pytesseract && apt-get install tesseract-ocr"
        }), 503

    if 'image' not in request.files:
        return jsonify({"error": "No image uploaded"}), 400

    file = request.files['image']
    if not file.filename:
        return jsonify({"error": "Empty file"}), 400

    try:
        image = Image.open(BytesIO(file.read()))
        # Enhance for better OCR
        if image.mode != 'RGB':
            image = image.convert('RGB')
        
        extracted_text = pytesseract.image_to_string(image, lang='eng+hin')
        
        if not extracted_text.strip():
            return jsonify({"error": "No text could be extracted from image"}), 422

        result = detector.analyze(extracted_text)
        result['extracted_text'] = extracted_text
        result['ocr_used'] = True
        return jsonify(result)

    except Exception as e:
        return jsonify({"error": f"Image processing failed: {str(e)}"}), 500


@app.route('/ocr/status')
def ocr_status():
    return jsonify({"available": OCR_AVAILABLE})


@app.route('/sample')
def get_sample():
    """Return sample scam messages for demo."""
    samples = [
        {
            "label": "KYC Fraud SMS",
            "text": "URGENT: Dear Customer, Your SBI account KYC is expired. Your account will be BLOCKED within 24 hours. Update KYC immediately: http://sbi-kyc-update.xyz/verify Click now or call 9876543210. This is your FINAL WARNING."
        },
        {
            "label": "Lottery Scam",
            "text": "Congratulations! You have WON Rs. 25,00,000 in our LUCKY DRAW! You are selected as our BUMPER PRIZE winner! To claim your reward, send processing fee of Rs. 5000 to UPI: luckydraw@paytm or call our agent at 8765432109 IMMEDIATELY!"
        },
        {
            "label": "Job Fraud",
            "text": "WORK FROM HOME JOB OFFER! Earn Rs. 8000-15000 daily! No experience required. Data entry job. Immediate joining. Registration fee only Rs. 999. Send to account 123456789012 IFSC: HDFC0001234. Contact: 7654321098"
        },
        {
            "label": "Digital Arrest Scam",
            "text": "This is Officer Sharma from Narcotics Control Bureau. Your Aadhaar number is linked to illegal drug trafficking. An FIR has been registered. You must pay Rs. 50,000 to avoid arrest. Transfer to UPI: ncb.officer@ybl or you will be arrested in 2 hours."
        },
        {
            "label": "Investment Fraud",
            "text": "🔥 GUARANTEED 100% RETURNS in 30 days! Join our exclusive FOREX trading group. Invest Rs. 10,000 get Rs. 20,000. Risk-FREE investment! Double your money! Already 5000+ investors profiting daily. Contact: invest.profit@upi Call: 9988776655"
        }
    ]
    return jsonify(samples)


if __name__ == '__main__':
    print("=" * 55)
    print("  🛡️  ScamGuard India — Starting Server")
    print("=" * 55)
    print(f"  OCR Available: {'✅ Yes' if OCR_AVAILABLE else '❌ No (install pytesseract)'}")
    print(f"  URL: http://127.0.0.1:5000")
    print("=" * 55)
    app.run(debug=True, host='0.0.0.0', port=5000)
