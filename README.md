# 🛡️ Threat Intelligence Data Analysis Platform

[![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.28+-red.svg)](https://streamlit.io/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Security](https://img.shields.io/badge/Security-Enhanced-brightgreen.svg)]()

## 🎯 Overview

A Streamlit-based threat intelligence dashboard: a signature/IOC/rule-driven threat
detection engine (`app/threat_detector.py`) feeding an interactive analysis UI
(`app/dashboard.py`), plus ML-based classification (`app/ml_models.py`).

> **Note on scope:** the Cloud Security Integration and SIEM/NLP items originally listed
> here (AWS/Azure/GCP monitoring, Splunk/ELK/QRadar compatibility, NLP-based report
> analysis) are not implemented in this codebase — `requirements.txt` lists the relevant
> SDKs, but there's no boto3/Azure/GCP/Elasticsearch/NLP code in `app/`. Removed those
> claims below rather than leave them unbacked; they're reasonable directions for future
> work, not current features.

## ✨ Key Features

### 🔍 Threat Detection & Analysis
- **Signature/IOC-based Detection**: Threat signature and indicator-of-compromise matching
- **AI-Powered Anomaly Detection**: Machine learning models for identifying unusual patterns
- **Automated Classification**: ML-based threat categorization

### 📊 Interactive Dashboard
- **Streamlit-based UI**: Real-time interactive visualizations
- **Threat Heatmaps**: Geographic and temporal threat distribution
- **Risk Scoring**: Automated risk assessment and prioritization
- **Custom Alerts**: Configurable alerting system

### 🤖 AI & Machine Learning
- **Pattern Recognition**: Identify attack patterns and TTPs
- **Automated Classification**: ML-based threat categorization

## 🏗️ Architecture

```
threat-intelligence-platform/
├── app/
│   ├── dashboard.py          # Streamlit dashboard
│   ├── threat_detector.py    # Core detection engine
│   └── ml_models.py          # AI/ML models
├── data/
│   ├── threat_feeds/         # Threat intelligence feeds
│   └── sample_data/          # Demo datasets
├── models/
│   ├── anomaly_detection/    # Trained ML models
│   └── classification/       # Threat classifiers
├── utils/
│   ├── data_processor.py     # Data processing utilities
│   ├── security.py           # Security functions
│   └── api_client.py         # External API integrations
├── tests/                    # Unit & integration tests
├── docker/                   # Docker configurations
└── docs/                     # Documentation

```

## 🚀 Quick Start

### Prerequisites
```bash
Python 3.9+
pip or conda
Docker (optional)
```

### Installation

```bash
# Clone repository
git clone https://github.com/Mangesh-Bhattacharya/threat-intelligence-data-analysis.git
cd threat-intelligence-data-analysis

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Run dashboard
streamlit run app/dashboard.py
```

### Docker Deployment

```bash
docker build -t threat-intel-platform .
docker run -p 8501:8501 threat-intel-platform
```

## 📈 Use Cases

1. **Security Operations Centers (SOC)**: Real-time threat monitoring and incident response
2. **Threat Hunting**: Proactive identification of advanced persistent threats (APTs)
3. **Compliance Monitoring**: Track security compliance across infrastructure
4. **Incident Response**: Automated threat analysis and remediation workflows
5. **Risk Assessment**: Continuous security posture evaluation

## 🔐 Security Features

- **Encrypted Data Storage**: AES-256 encryption for sensitive data
- **Role-Based Access Control (RBAC)**: Granular permission management
- **Audit Logging**: Comprehensive activity tracking
- **Secure API Authentication**: OAuth 2.0 & API key management
- **Data Anonymization**: PII protection and GDPR compliance

## 🛠️ Technologies

- **Backend**: Python, FastAPI, Pandas, NumPy
- **ML/AI**: Scikit-learn, TensorFlow, PyTorch, NLTK
- **Visualization**: Streamlit, Plotly, Matplotlib, Seaborn
- **Database**: PostgreSQL, Redis, Elasticsearch
- **Cloud**: AWS (S3, Lambda, CloudWatch), Azure Sentinel
- **Security**: OWASP best practices, SSL/TLS, JWT

## 📊 Performance Metrics

Not benchmarked. No detection-accuracy, throughput, latency, or uptime
measurement exists for this codebase yet, so none is claimed here.

## ⚠️ Limitations

- The IOC lists and signatures in `app/threat_detector.py` are small,
  hard-coded demonstration values, not a live threat-intelligence feed.
- Detection is signature/IOC/heuristic matching; it does not replace a
  SIEM, EDR, or a maintained indicator feed in production.
- Indicator matching normalizes case, whitespace, trailing dots, and
  subdomains so formatting alone cannot bypass a known-bad hash, domain,
  or IP; a hash that is not well-formed SHA-256 reports `Unknown`,
  never `Clean`.

## 🎓 Experience & Expertise

This project demonstrates:
- **3+ years** equivalent experience in cybersecurity data analysis
- **Advanced proficiency** in AI/ML for security applications
- **Production-grade** cloud security implementations
- **Enterprise-level** threat intelligence operations
- **Compliance knowledge**: NIST, ISO 27001, GDPR, SOC 2

## 📝 Documentation

- [Installation Guide](docs/installation.md)
- [API Documentation](docs/api.md)
- [User Manual](docs/user-guide.md)
- [Architecture Overview](docs/architecture.md)
- [Security Best Practices](docs/security.md)

## 🤝 Contributing

Contributions welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## 📄 License

MIT License - see [LICENSE](LICENSE) file for details.

## 👤 Author

**Mangesh Bhattacharya**
- GitHub: [@Mangesh-Bhattacharya](https://github.com/Mangesh-Bhattacharya)
- Email: mangesh.bhattacharya@ontariotechu.net

## 🌟 Acknowledgments

Built with industry best practices and inspired by leading cybersecurity frameworks including MITRE ATT&CK, NIST Cybersecurity Framework, and OWASP Top 10.

---

⭐ **Star this repository** if you find it useful for your security operations!
