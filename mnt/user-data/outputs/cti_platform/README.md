# 🛡️ OSINT-Driven Cyber Threat Intelligence Platform

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: Academic](https://img.shields.io/badge/license-Academic-green.svg)](LICENSE)
[![Status: Production Ready](https://img.shields.io/badge/status-production%20ready-brightgreen.svg)]()

> **A comprehensive, defensive OSINT-driven Cyber Threat Intelligence platform for SOC operations and security research**

## 📋 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Usage](#usage)
- [Dashboard](#dashboard)
- [OSINT Sources](#osint-sources)
- [Scoring Methodology](#scoring-methodology)
- [Project Structure](#project-structure)
- [Testing](#testing)
- [Use Cases](#use-cases)
- [Ethics & Legal](#ethics--legal)
- [Contributing](#contributing)
- [Academic Usage](#academic-usage)
- [License](#license)

## 🎯 Overview

This project implements a **production-grade Cyber Threat Intelligence (CTI) platform** that automates the process of:

1. **Ingesting** network indicators (IP addresses, domains) from PCAPs, logs, or CSV files
2. **Enriching** indicators using free OSINT sources (AbuseIPDB, AlienVault OTX, ThreatFox, URLhaus)
3. **Correlating** intelligence across multiple sources for comprehensive threat profiles
4. **Scoring** threats using multi-dimensional algorithms (Risk, Severity, Confidence, Priority)
5. **Visualizing** intelligence through a modern web dashboard with 3D visualizations
6. **Supporting** SOC analysts with actionable threat intelligence and recommended actions

### Why This Project?

- ✅ **100% Free & Open Source**: Uses only free OSINT sources, no paid APIs required
- ✅ **Educational**: Perfect for learning CTI concepts and defensive security
- ✅ **Production-Ready**: Suitable for real SOC environments
- ✅ **Ethical**: Strictly defensive, no offensive capabilities
- ✅ **Modern UI**: Beautiful cybersecurity-themed dashboard with 3D visualizations
- ✅ **Well-Documented**: Comprehensive documentation and inline comments

## ✨ Features

### Core Capabilities

- **Multi-Source Intelligence Enrichment**
  - AbuseIPDB (IP reputation and abuse confidence)
  - AlienVault OTX (threat pulses and community intelligence)
  - ThreatFox (malware IOC feed from abuse.ch)
  - URLhaus (malicious URL database from abuse.ch)

- **Advanced Threat Scoring**
  - Multi-dimensional scoring (Risk, Severity, Confidence, Priority)
  - Weighted algorithms with configurable thresholds
  - Automated action recommendations
  - Score breakdown and transparency

- **Intelligent Correlation**
  - Cross-source validation and consensus
  - Threat categorization (malware, phishing, C2, exploit, etc.)
  - Geolocation aggregation
  - Malware family tracking

- **Modern Dashboard**
  - Real-time threat monitoring
  - 3D visualizations (globe, scatter plots, timelines)
  - Interactive data tables with filtering
  - Risk distribution charts
  - Dark cybersecurity theme

- **Data Management**
  - SQLite database for persistent storage
  - Complete indicator profiles
  - Historical tracking
  - Analyst action logging

### Technical Features

- **Robust Ingestion**
  - IPv4/IPv6 validation
  - Domain name validation (RFC-compliant)
  - Automatic type detection
  - CSV file support
  - Deduplication

- **Rate Limiting & Error Handling**
  - Respectful API usage
  - Timeout handling
  - Graceful degradation
  - Error resilience

- **Performance**
  - Fast validation (~10,000 indicators/second)
  - Optimized database queries
  - Efficient memory usage

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                         USER INTERFACE                           │
│                  (Streamlit Dashboard + 3D Viz)                  │
└────────────────────────────┬────────────────────────────────────┘
                             │
┌────────────────────────────┴────────────────────────────────────┐
│                      ANALYSIS LAYER                              │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐         │
│  │   Scoring    │  │ Correlation  │  │   Storage    │         │
│  │   Engine     │  │   Engine     │  │  (SQLite)    │         │
│  └──────────────┘  └──────────────┘  └──────────────┘         │
└────────────────────────────┬────────────────────────────────────┘
                             │
┌────────────────────────────┴────────────────────────────────────┐
│                    ENRICHMENT LAYER                              │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐       │
│  │ AbuseIPDB│  │   OTX    │  │ThreatFox │  │ URLhaus  │       │
│  └──────────┘  └──────────┘  └──────────┘  └──────────┘       │
└────────────────────────────┬────────────────────────────────────┘
                             │
┌────────────────────────────┴────────────────────────────────────┐
│                    INGESTION LAYER                               │
│         (Validation, Normalization, Deduplication)               │
└────────────────────────────┬────────────────────────────────────┘
                             │
                    ┌────────┴─────────┐
                    │  Network Data    │
                    │ (PCAP/Logs/CSV)  │
                    └──────────────────┘
```

### Data Flow

```
Network Indicators → Validation → OSINT Queries → Intelligence Aggregation → 
Score Calculation → Database Storage → Dashboard Display → Analyst Action
```

## 🚀 Installation

### Prerequisites

- Python 3.8 or higher
- pip (Python package manager)
- 2GB RAM minimum (4GB recommended)
- Internet connection for OSINT queries

### Step 1: Clone Repository

```bash
git clone https://github.com/yourusername/cti-platform.git
cd cti-platform
```

### Step 2: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 3: Configure (Optional)

```bash
# Copy example configuration
cp config/config_example.py config/config.py

# Edit config.py to add API keys (optional but recommended for better results)
# Get free AbuseIPDB key: https://www.abuseipdb.com/
```

### Step 4: Verify Installation

```bash
python tests/test_suite.py
```

Expected output: `All tests passed!`

## 🎬 Quick Start

### Method 1: Run Dashboard

```bash
streamlit run src/dashboard.py
```

Then open your browser to `http://localhost:8501`

### Method 2: Process Indicators via Python

```python
from src.pipeline import CTIPipeline

# Initialize platform
pipeline = CTIPipeline()

# Process indicators
indicators = ['8.8.8.8', '1.1.1.1', 'example.com']
results = pipeline.process_indicators(indicators)

# View results
for result in results['indicators']:
    print(f"{result['indicator']['indicator']}: {result['scoring']['risk_level']}")
```

### Method 3: Process CSV File

```bash
# Create a CSV with columns: indicator, type
# Example: data/sample_indicators.csv

python -c "
from src.pipeline import CTIPipeline
pipeline = CTIPipeline()
results = pipeline.process_csv('data/sample_indicators.csv')
print(f\"Processed {len(results['indicators'])} indicators\")
"
```

## 📊 Dashboard

The dashboard provides four main views:

### 1. **Dashboard** (Main View)
- Real-time metrics (total indicators, critical threats, avg risk)
- Risk distribution chart
- 3D threat globe (geographic distribution)
- Priority timeline
- 3D analysis space (Risk × Severity × Confidence)
- Filterable indicator table

### 2. **Analyze Indicators**
- Manual entry or CSV upload
- Real-time processing with progress
- Immediate results display
- Export capabilities

### 3. **Indicator Lookup**
- Deep dive into specific indicators
- Complete enrichment history
- Score breakdown
- Recommended actions

### 4. **Statistics**
- Platform-wide analytics
- Indicators by type and risk level
- Trend analysis
- Export reports

### Dashboard Features

- **Interactive 3D Visualizations**
  - Rotatable 3D globe showing threat origins
  - 3D scatter plot for multi-dimensional analysis
  - Hover tooltips with detailed information
  
- **Dark Cybersecurity Theme**
  - Navy gradient background
  - Neon blue accents (#00f5ff)
  - Professional appearance
  
- **Real-time Filtering**
  - Filter by risk level
  - Filter by priority
  - Search indicators
  
- **Responsive Design**
  - Works on desktop and tablet
  - Collapsible sidebar
  - Adaptive layouts

## 🔍 OSINT Sources

### AbuseIPDB
- **Type**: IP Reputation Database
- **Data**: Abuse confidence score, report count, ISP, geolocation, Tor detection
- **Cost**: Free tier available (requires API key)
- **Rate Limit**: 1,000 requests/day (free tier)

### AlienVault OTX
- **Type**: Open Threat Exchange
- **Data**: Threat pulses, reputation, malware families, ASN, geolocation
- **Cost**: Free (no API key required for basic access)
- **Rate Limit**: Generous

### ThreatFox (abuse.ch)
- **Type**: IOC Feed
- **Data**: Malware families, threat types, confidence levels, IOC counts
- **Cost**: Free
- **Rate Limit**: Reasonable for normal use

### URLhaus (abuse.ch)
- **Type**: Malicious URL Database
- **Data**: Malicious URLs, malware tags, host analysis
- **Cost**: Free
- **Rate Limit**: Reasonable for normal use

## 📈 Scoring Methodology

### Risk Score (0-100)

```
Risk = (AbuseConfidence × 0.35) + 
       (ThreatSignals × 0.25) + 
       (MalwareAssociation × 0.20) + 
       (SourceConsensus × 0.15) + 
       (Recency × 0.05)
```

**Risk Levels**:
- **Critical**: ≥80 (Immediate attention required)
- **High**: ≥60 (Priority investigation)
- **Medium**: ≥40 (Investigate when possible)
- **Low**: ≥20 (Monitor)
- **Clean**: <20 (Likely benign)

### Severity Score (0-100)

Starts with Risk Score, adds bonuses for:
- Ransomware: +10
- C2 Infrastructure: +10
- Exploit Kits: +10

**Severity Levels**: Critical, High, Medium, Low, Informational

### Confidence Score (0-100)

```
Confidence = (SourceAgreement × 0.6) + (DataCompleteness × 0.4) × 100
```

**Confidence Levels**: High (≥75), Medium (≥50), Low (≥25), Very Low (<25)

### Priority Score (0-100)

```
Priority = (Risk × 0.4) + (Severity × 0.3) + (Confidence × 0.3)
```

**Priority Levels**: Critical, High, Medium, Low, Informational

### Recommended Actions

| Risk Level | Confidence | Recommended Action |
|------------|-----------|-------------------|
| Critical | High/Medium | **block_recommended** |
| Critical | Low | **investigate_urgently** |
| High | High | **investigate_and_consider_blocking** |
| High | Medium/Low | **investigate** |
| Medium | Any | **investigate** |
| Low | Any | **monitor** |
| Clean | High | **whitelist_candidate** |

## 📁 Project Structure

```
cti_platform/
├── src/
│   ├── ingestion.py          # Indicator validation & normalization
│   ├── enrichment.py          # OSINT source integration
│   ├── correlation.py         # Intelligence correlation engine
│   ├── scoring.py             # Multi-dimensional scoring
│   ├── storage.py             # SQLite database management
│   ├── pipeline.py            # Main orchestration pipeline
│   └── dashboard.py           # Streamlit web dashboard
├── data/
│   └── sample_indicators.csv  # Example input data
├── tests/
│   └── test_suite.py          # Comprehensive test suite
├── config/
│   └── config_example.py      # Configuration template
├── docs/
│   ├── create_documentation.py         # Documentation generator
│   └── CTI_Platform_Project_Documentation.docx
├── requirements.txt           # Python dependencies
└── README.md                  # This file
```

## 🧪 Testing

Run the comprehensive test suite:

```bash
python tests/test_suite.py
```

**Test Coverage**:
- ✓ Indicator ingestion and validation
- ✓ Enrichment structure and API handling
- ✓ Intelligence correlation logic
- ✓ Threat scoring algorithms
- ✓ Storage operations and queries
- ✓ End-to-end pipeline integration
- ✓ CSV file processing

**Test Indicators**:
- Benign: Google DNS (8.8.8.8), Cloudflare DNS (1.1.1.1)
- Testing: TEST-NET addresses, reserved domains

## 🎯 Use Cases

### 1. Network Traffic Analysis
- Extract IPs from PCAP files
- Identify C2 servers
- Detect data exfiltration
- Prioritize suspicious connections

### 2. Log Analysis & Triage
- Process firewall logs
- Analyze IDS/IPS alerts
- Investigate DNS queries
- Correlate multiple sources

### 3. Threat Hunting
- Proactive IOC searches
- Validate threat feeds
- Track APT infrastructure
- Monitor malware families

### 4. Incident Response
- Rapid indicator assessment
- Context gathering
- Infrastructure mapping
- Attribution support

### 5. SOC Operations
- Prioritized work queues
- Decision support
- Analyst action tracking
- Management reporting

## ⚖️ Ethics & Legal

### Ethical Principles

1. **Defensive Only**: Platform is designed exclusively for defensive security
2. **No Weaponization**: No automated blocking or offensive actions
3. **Privacy Protection**: No PII collection or processing
4. **Responsible Use**: Intelligence for security, not surveillance
5. **Transparency**: Open source, auditable code

### Legal Compliance

- ✅ All OSINT sources are freely accessible
- ✅ API rate limits are respected
- ✅ No unauthorized system access
- ✅ Compliance with academic research ethics
- ✅ No personal data collection

### Responsible Use Guidelines

Users should:
- Operate only within authorized networks
- Respect privacy and data protection laws
- Use intelligence for defensive purposes only
- Validate information before action
- Document analyst decisions

## 📚 Academic Usage

This project is designed for academic evaluation and learning:

### For Students
- Learn practical CTI concepts
- Understand OSINT integration
- Practice defensive security
- Develop full-stack security skills
- Build portfolio project

### For Instructors
- Comprehensive teaching material
- Real-world security application
- Ethical security practices
- Evaluation-ready documentation
- Extensible for assignments

### Academic Documentation
See `docs/CTI_Platform_Project_Documentation.docx` for:
- Complete project report
- Architecture details
- Implementation guide
- Testing methodology
- Ethics discussion
- Future scope

### Viva Preparation Points

**Key Concepts to Explain**:
1. Difference between CTI and vulnerability management
2. Why multi-source correlation improves accuracy
3. How scoring weights were chosen
4. Why SQLite vs. other databases
5. Dashboard design decisions
6. Ethical considerations in automation
7. Defensive vs. offensive security

## 🤝 Contributing

Contributions welcome! Areas for improvement:

- Additional OSINT source integrations
- Machine learning-based scoring
- Performance optimizations
- Additional visualization types
- Documentation improvements
- Test coverage expansion

## 📝 License

This project is released for academic and educational use. See LICENSE file for details.

## 🙏 Acknowledgments

- **OSINT Community**: For maintaining free threat intelligence sources
- **AbuseIPDB**: IP abuse reporting database
- **AlienVault**: Open Threat Exchange platform
- **abuse.ch**: ThreatFox and URLhaus feeds
- **Streamlit**: Beautiful web app framework
- **Plotly**: Interactive visualization library

## 📧 Contact

For questions, issues, or collaboration:
- Open an issue on GitHub
- Submit a pull request
- Email: [your-email@example.com]

## 🌟 Star This Project

If you find this project useful for your learning or work, please consider giving it a star! ⭐

---

**Disclaimer**: This tool is for defensive security, research, and educational purposes only. Users are responsible for compliance with applicable laws and regulations. The authors are not responsible for misuse of this software.

**Version**: 1.0.0  
**Last Updated**: January 2025  
**Status**: Production Ready
