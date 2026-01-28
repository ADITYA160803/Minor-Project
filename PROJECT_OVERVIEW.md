# OSINT-Based Cyber Threat Intelligence Platform
## Project: ThreatScope - Defensive CTI Analytics System

### Executive Summary
ThreatScope is an educational, defensive cybersecurity platform that aggregates Open-Source Intelligence (OSINT) to enrich network indicators, correlate threats, and provide actionable intelligence for Security Operations Centers (SOCs). The system processes network-derived indicators (IP addresses, domains, URLs) through multiple OSINT sources, applies risk scoring algorithms, and presents results via an analyst-friendly dashboard.

### System Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                    ThreatScope CTI Platform                      │
└─────────────────────────────────────────────────────────────────┘

┌──────────────────┐
│  Data Sources    │
│  - PCAP Files    │
│  - CSV Logs      │
│  - Sample Data   │
└────────┬─────────┘
         │
         ▼
┌──────────────────────────────────────────────────────────────┐
│                    INGESTION LAYER                           │
│  - CSV Parser                                                │
│  - Indicator Extraction (IPs, Domains, URLs, Hashes)         │
│  - Deduplication & Normalization                             │
└────────┬─────────────────────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────────────────────────────┐
│                  OSINT ENRICHMENT LAYER                      │
│  ┌─────────────┐  ┌─────────────┐  ┌──────────────┐        │
│  │ AbuseIPDB   │  │AlienVault   │  │VirusTotal    │        │
│  │  API        │  │   OTX       │  │(Optional)    │        │
│  └─────────────┘  └─────────────┘  └──────────────┘        │
│                                                              │
│  - Rate Limiting & Error Handling                           │
│  - Parallel Enrichment                                      │
│  - Data Normalization                                       │
└────────┬─────────────────────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────────────────────────────┐
│              CORRELATION & ANALYSIS ENGINE                   │
│  - Multi-source Intelligence Fusion                         │
│  - Threat Category Mapping                                  │
│  - Historical Context Integration                           │
│  - Pattern Recognition                                      │
└────────┬─────────────────────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────────────────────────────┐
│                  SCORING & PRIORITIZATION                    │
│  - Risk Score Calculation (0-100)                           │
│  - Severity Level (Low/Medium/High/Critical)                │
│  - Confidence Score (0-100)                                 │
│  - Priority Ranking                                         │
└────────┬─────────────────────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────────────────────────────┐
│                    STORAGE LAYER                             │
│  - SQLite Database (Local)                                  │
│  - JSON Cache                                               │
│  - Historical Data Retention                                │
└────────┬─────────────────────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────────────────────────────┐
│              AUTOMATION LAYER (n8n)                          │
│  - Scheduled Enrichment Jobs                                │
│  - Alert Generation                                         │
│  - Report Generation                                        │
│  - Webhook Integrations                                     │
└────────┬─────────────────────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────────────────────────────┐
│              VISUALIZATION DASHBOARD                         │
│  - Threat Intelligence Summary                              │
│  - Risk Distribution Charts                                 │
│  - Geographic Threat Map                                    │
│  - Timeline Analysis                                        │
│  - Indicator Details View                                   │
│  - Export & Reporting                                       │
└──────────────────────────────────────────────────────────────┘
```

### Core Components

#### 1. Data Ingestion Module
- **Purpose**: Parse and normalize network indicators from various sources
- **Technology**: Python with Pandas
- **Input**: CSV files with columns: indicator, type, timestamp, source
- **Output**: Normalized indicator objects

#### 2. OSINT Enrichment Engine
- **Purpose**: Query multiple threat intelligence sources
- **APIs Used**:
  - AbuseIPDB (IP reputation)
  - AlienVault OTX (comprehensive threat data)
  - VirusTotal (optional, file/URL analysis)
- **Rate Limiting**: Implements exponential backoff
- **Caching**: Reduces redundant API calls

#### 3. Correlation Engine
- **Purpose**: Combine intelligence from multiple sources
- **Features**:
  - Cross-source validation
  - Conflicting data resolution
  - Threat actor attribution
  - Campaign tracking

#### 4. Scoring Algorithm
- **Risk Score Formula**:
  ```
  Risk = (Abuse_Score × 0.4) + (Malicious_Votes × 0.3) + 
         (Threat_Categories × 0.2) + (Recency × 0.1)
  ```
- **Severity Levels**:
  - Critical: Risk ≥ 80
  - High: 60 ≤ Risk < 80
  - Medium: 40 ≤ Risk < 60
  - Low: Risk < 40

#### 5. Dashboard (Streamlit)
- **Real-time Metrics**
- **Interactive Filtering**
- **Export Capabilities**
- **Alert Configuration**

### Technology Stack

| Component | Technology | Justification |
|-----------|------------|---------------|
| Backend | Python 3.9+ | Rich ecosystem, easy for beginners |
| Data Processing | Pandas, NumPy | Efficient data manipulation |
| Database | SQLite | Lightweight, no server required |
| Automation | n8n | Visual workflow, beginner-friendly |
| Dashboard | Streamlit | Quick prototyping, Python-native |
| Visualization | Plotly, Matplotlib | Interactive charts |
| API Clients | Requests, aiohttp | HTTP operations |
| Testing | Pytest | Unit and integration testing |

### Key Features

1. **Multi-Source Intelligence Aggregation**
   - Parallel API queries
   - Unified data model
   - Conflict resolution

2. **Advanced Scoring System**
   - Weighted multi-factor analysis
   - Confidence intervals
   - Historical trending

3. **Analyst-Friendly Dashboard**
   - Intuitive UI
   - Drill-down capabilities
   - Export formats (CSV, JSON, PDF)

4. **Automation & Alerting**
   - Scheduled enrichment
   - Threshold-based alerts
   - Email/webhook notifications

5. **Ethical & Defensive Focus**
   - Read-only operations
   - No active scanning
   - Privacy-conscious
   - Rate-limited API usage

### Project Timeline (6 Weeks)

**Week 1: Foundation**
- Environment setup
- Data ingestion module
- Sample data creation

**Week 2: OSINT Integration**
- API client development
- AbuseIPDB integration
- AlienVault OTX integration

**Week 3: Intelligence Processing**
- Correlation engine
- Scoring algorithm
- Database schema

**Week 4: Automation**
- n8n workflow setup
- Alert system
- Scheduled jobs

**Week 5: Dashboard**
- Streamlit UI
- Visualizations
- Export features

**Week 6: Testing & Documentation**
- Integration testing
- Project report
- Presentation preparation

### Deliverables

1. **Source Code** (GitHub Repository)
2. **Documentation** (Technical + User Guides)
3. **Project Report** (Academic Format)
4. **Presentation Slides** (Viva Preparation)
5. **Demo Video** (System Walkthrough)
6. **Sample Datasets** (Test Data)

### Ethical Considerations

- **Defensive Purpose Only**: No offensive security testing
- **API Compliance**: Respects rate limits and ToS
- **Privacy**: No PII collection or storage
- **Transparency**: Clear attribution of OSINT sources
- **Educational Use**: Designed for learning, not production

### Success Metrics

- ✅ Successfully enriches 95%+ of indicators
- ✅ Processes 100+ indicators in < 5 minutes
- ✅ Achieves 90%+ accuracy in risk scoring
- ✅ Dashboard loads in < 3 seconds
- ✅ Zero false positive critical alerts in testing

### Future Enhancements

- Machine learning-based scoring
- Real-time streaming data support
- Integration with MISP
- Custom threat feed creation
- Advanced correlation using graph databases
