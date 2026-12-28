# 🔐 SECRET SCAN – Secrets Leak Scanner

## 📌 Project Overview

SECRET SCAN is a Python-based cybersecurity application designed to detect exposed sensitive information and hardcoded credentials in source code.

It helps developers identify potential security risks before publishing their applications.

## 🎯 Objectives

- Detect accidentally exposed secrets in source code.
- Identify hardcoded passwords and API keys.
- Classify security issues based on severity.
- Provide recommendations to fix detected vulnerabilities.
- Promote secure coding practices.

## 🚀 Key Features

- API Key Detection
- Password Detection
- Access Token Detection
- Database Credential Detection
- Private Key Detection
- Code File Scanning
- Severity Classification
- Security Recommendations
- Scan History
- PDF Security Report Generation

## 🛠️ Technologies Used

- Python
- Flask
- HTML5
- CSS3
- JavaScript
- Regular Expressions

## 📂 Project Structure

```text
Secrets-Leak-Scanner/
│
├── secret_scan/
│   ├── app.py
│   ├── scanner.py
│   ├── pdf_report.py
│   ├── requirements.txt
│   │
│   ├── templates/
│   │   └── index.html
│   │
│   ├── uploads/
│   └── reports/
│
└── .gitignore
```

## ⚙️ Installation

1. Clone the repository:

```bash
git clone https://github.com/abinaya-coder342/Secrets-Leak-Scanner.git
```

2. Navigate to the project directory:

```bash
cd Secrets-Leak-Scanner/secret_scan
```

3. Install dependencies:

```bash
pip install -r requirements.txt
```

4. Run the application:

```bash
python app.py
```

5. Open your browser and visit:

```text
http://127.0.0.1:5000
```

## 🔍 How It Works

1. User enters source code or uploads a supported file.
2. The scanner analyzes the code.
3. Potentially exposed secrets are identified.
4. Security risks are classified.
5. Recommendations are provided.
6. A security report can be generated.

## 🔮 Future Enhancements

- GitHub Repository Scanning
- Advanced Secret Detection
- Real-Time Code Analysis
- AI-Based Security Assistant
- Automated Security Recommendations

## 👩‍💻 Developer

**Abinaya**

Information Technology Student

## 📜 Disclaimer

This project is developed for educational and cybersecurity awareness purposes. Use it only on source code and repositories you are authorized to analyze.
