# 🛡️ ScamGuard India
### AI-Powered Cyber Fraud Evidence Assistant

---

## 🔍 What It Does

ScamGuard India is a local AI-powered tool that helps Indian citizens:

- **Detect** fraud patterns in suspicious SMS, WhatsApp, email messages
- **Extract** key evidence: UPI IDs, phone numbers, suspicious URLs, bank accounts, IFSC codes
- **Score** the fraud risk from 0–100 (Low / Medium / High / Critical)
- **Classify** fraud type: KYC Fraud, Lottery Scam, Job Fraud, Investment Fraud, etc.
- **Generate** a structured cyber complaint ready to file at cybercrime.gov.in
- **Guide** next steps including calling 1930, contacting banks, etc.
- **OCR** support for screenshot analysis (requires Tesseract)

---

## 🖥️ Setup Instructions (PyCharm / Windows)

### Step 1: Clone or create the project folder
```
scamguard_india/
├── app.py
├── requirements.txt
├── README.md
└── templates/
    └── index.html
```

### Step 2: Install Python dependencies

Open PyCharm Terminal or Command Prompt:

```bash
pip install flask pillow pytesseract
```

### Step 3: Install Tesseract OCR (for screenshot analysis)

**Windows:**
1. Download from: https://github.com/UB-Mannheim/tesseract/wiki
2. Install to: `C:\Program Files\Tesseract-OCR\`
3. Add to PATH or set in code

**Linux/Ubuntu:**
```bash
sudo apt install tesseract-ocr
```

**macOS:**
```bash
brew install tesseract
```

### Step 4: Run the application

```bash
python app.py
```

Open your browser: **http://127.0.0.1:5000**

---

## 🎯 Fraud Categories Detected

| Category | Description |
|---|---|
| KYC Fraud | Fake account block / KYC expiry messages |
| Bank Fraud | Unauthorized transaction alerts |
| Phishing | Credential theft via fake links |
| Lottery / Prize | You've won a prize scams |
| Job Fraud | Work-from-home fake job offers |
| Investment Fraud | Guaranteed returns / Ponzi schemes |
| Loan Fraud | Fake pre-approved loan offers |
| Impersonation | Fake CBI/NCB/ED/IT officers |
| Urgency Pressure | Psychological manipulation tactics |

---

## ⚖️ Legal Sections Referenced

- IT Act 2000 — Section 66, 66C, 66D, 43
- IPC — Section 406, 415, 419, 420, 170
- SEBI Act 1992 (for investment fraud)
- Prize Chits & Money Circulation Schemes Act

---

## 🆘 Emergency Contacts

- **National Cyber Crime Helpline:** 1930 (24x7)
- **Online Complaint:** https://cybercrime.gov.in
- **RBI Ombudsman:** https://www.rbi.org.in

---

## 📌 Notes

- This tool runs **100% locally** — no data is sent to any external server
- OCR requires Tesseract to be installed separately
- This is a support tool, NOT legal advice
- Always consult a legal professional for serious cases

---

*Made with ❤️ for India's digital safety*
