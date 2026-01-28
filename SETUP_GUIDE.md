# ThreatScope Setup Guide
# Complete Installation and Configuration Instructions

## System Requirements

### Hardware
- CPU: 2+ cores (4 recommended)
- RAM: 4GB minimum (8GB recommended)
- Storage: 5GB free space
- Internet: Stable connection for API calls

### Software
- Python 3.9 or higher
- pip (Python package manager)
- Git (for version control)
- Optional: Docker (for n8n)

### Operating Systems
- Linux (Ubuntu 20.04+)
- macOS (10.15+)
- Windows 10/11 with WSL2

## Step-by-Step Installation

### Step 1: Clone or Download Project

```bash
# Option A: Clone from GitHub
git clone https://github.com/yourusername/threatscope.git
cd threatscope

# Option B: Extract from ZIP
unzip threatscope.zip
cd threatscope
```

### Step 2: Create Virtual Environment

```bash
# Create virtual environment
python3 -m venv venv

# Activate virtual environment
# On Linux/Mac:
source venv/bin/activate

# On Windows:
venv\Scripts\activate
```

### Step 3: Install Dependencies

```bash
# Upgrade pip
pip install --upgrade pip

# Install requirements
pip install -r requirements.txt

# Verify installation
python -c "import streamlit; import pandas; import requests; print('All packages installed successfully')"
```

### Step 4: Get API Keys (FREE)

#### AbuseIPDB
1. Visit: https://www.abuseipdb.com/register
2. Create free account
3. Navigate to: https://www.abuseipdb.com/account/api
4. Generate API key
5. Free tier: 1,000 requests/day

#### AlienVault OTX
1. Visit: https://otx.alienvault.com/api
2. Create free account
3. Go to Settings → API Integration
4. Copy your API key
5. Free tier: 10,000 requests/hour

#### VirusTotal (Optional)
1. Visit: https://www.virustotal.com/gui/join-us
2. Create free account
3. Navigate to: https://www.virustotal.com/gui/my-apikey
4. Copy API key
5. Free tier: 500 requests/day

### Step 5: Configure API Keys

Create a `.env` file in the project root:

```bash
# Create .env file
cat > .env << EOF
# AbuseIPDB Configuration
ABUSEIPDB_API_KEY=your_abuseipdb_key_here

# AlienVault OTX Configuration
OTX_API_KEY=your_otx_key_here

# VirusTotal Configuration (Optional)
VT_API_KEY=your_virustotal_key_here

# Email Alerts (Optional)
ALERT_EMAIL=your.email@gmail.com
ALERT_PASSWORD=your_app_password

# n8n Integration (Optional)
N8N_WEBHOOK_URL=http://localhost:5678/webhook/threatscope
EOF
```

**Alternative**: Edit `config.py` directly and replace API key placeholders.

### Step 6: Initialize Database

```bash
# Initialize database and create tables
python database.py

# You should see: "Database initialized successfully"
```

### Step 7: Create Sample Data

```bash
# Create sample indicators for testing
python ingestion.py

# This creates data/sample_indicators.csv
```

### Step 8: Test Installation

```bash
# Run quick test
python -c "from threatscope import ThreatScopePipeline; pipeline = ThreatScopePipeline(); print('ThreatScope initialized successfully')"
```

## Running ThreatScope

### Option 1: Dashboard (Recommended for Students)

```bash
# Launch Streamlit dashboard
streamlit run dashboard.py

# Dashboard will open at: http://localhost:8501
```

### Option 2: Command Line

```bash
# Process indicators programmatically
python threatscope.py
```

### Option 3: Interactive Python

```python
from threatscope import ThreatScopePipeline

# Initialize pipeline
pipeline = ThreatScopePipeline()

# Process a single indicator
result = pipeline.process_indicator('8.8.8.8', 'ipv4')

# View results
print(f"Risk Score: {result['scores']['total_risk_score']}")
print(f"Severity: {result['scores']['severity']}")

# Get statistics
stats = pipeline.get_summary_statistics()
print(stats)

# Close pipeline
pipeline.close()
```

## Configuration

### Adjusting Scoring Weights

Edit `config.py`:

```python
SCORING_WEIGHTS = {
    "abuse_score": 0.4,      # Adjust based on your needs
    "malicious_votes": 0.3,
    "threat_categories": 0.2,
    "recency": 0.1,
}
```

### Changing Severity Thresholds

```python
SEVERITY_THRESHOLDS = {
    "critical": 80,  # Scores >= 80 are critical
    "high": 60,
    "medium": 40,
    "low": 0,
}
```

### Enabling Features

```python
FEATURES = {
    "geolocation": True,
    "whois_lookup": False,  # Disabled by default (rate limits)
    "historical_analysis": True,
    "threat_hunting": True,
}
```

## Data Import

### CSV Format

Create a CSV file with the following format:

```csv
indicator,type,source,timestamp
8.8.8.8,ipv4,network_log,2025-01-27T10:00:00Z
malicious-domain.com,domain,firewall_log,2025-01-27T11:30:00Z
185.220.101.1,ipv4,ids_alert,2025-01-27T12:15:00Z
```

### Import via Dashboard

1. Open dashboard: http://localhost:8501
2. Go to "Operations" tab
3. Upload CSV file
4. Click "Process File"

### Import via Code

```python
from threatscope import ThreatScopePipeline

pipeline = ThreatScopePipeline()
stats = pipeline.ingest_indicators('path/to/indicators.csv')
print(stats)
```

## Troubleshooting

### Issue: API Key Errors

**Symptom**: "API key not configured"

**Solution**:
1. Check `.env` file exists and contains valid keys
2. Or edit `config.py` directly
3. Verify keys are correct (no extra spaces)

### Issue: Database Locked

**Symptom**: "database is locked"

**Solution**:
```bash
# Close any running instances
pkill -f streamlit
pkill -f threatscope

# Delete lock file
rm data/threatscope.db-journal

# Restart application
```

### Issue: Rate Limit Errors

**Symptom**: "Rate limit exceeded"

**Solution**:
1. Wait for rate limit window to reset
2. Reduce batch size in config
3. Increase delays between requests
4. Use caching (already implemented)

### Issue: Missing Dependencies

**Symptom**: "ModuleNotFoundError"

**Solution**:
```bash
# Reinstall requirements
pip install -r requirements.txt --force-reinstall
```

### Issue: Dashboard Won't Start

**Symptom**: Port already in use

**Solution**:
```bash
# Use different port
streamlit run dashboard.py --server.port 8502

# Or kill existing process
lsof -ti:8501 | xargs kill
```

## Testing

### Run Tests

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=. --cov-report=html

# Run specific test file
pytest test_enrichment.py
```

### Manual Testing

1. **Test Enrichment**:
   ```bash
   python osint_enrichment.py
   ```

2. **Test Database**:
   ```bash
   python database.py
   ```

3. **Test Ingestion**:
   ```bash
   python ingestion.py
   ```

4. **Test Scoring**:
   ```bash
   python correlation_scoring.py
   ```

## Production Deployment

### Security Checklist

- [ ] Change default database location
- [ ] Use environment variables for all secrets
- [ ] Enable HTTPS
- [ ] Set up proper authentication
- [ ] Configure firewall rules
- [ ] Regular backups of database
- [ ] Monitor API usage
- [ ] Set up logging and monitoring

### Performance Optimization

1. **Database Indexing**: Already implemented
2. **Caching**: Already implemented
3. **Batch Processing**: Adjust batch sizes
4. **Rate Limiting**: Configure based on API tier

### Backup

```bash
# Backup database
cp data/threatscope.db data/threatscope_backup_$(date +%Y%m%d).db

# Backup configuration
tar -czf threatscope_config_backup.tar.gz config.py .env

# Restore from backup
cp data/threatscope_backup_YYYYMMDD.db data/threatscope.db
```

## Updating

```bash
# Pull latest changes
git pull origin main

# Update dependencies
pip install -r requirements.txt --upgrade

# Restart application
```

## Uninstallation

```bash
# Deactivate virtual environment
deactivate

# Remove project directory
rm -rf threatscope/

# Or keep data
mkdir threatscope_backup
mv threatscope/data threatscope_backup/
rm -rf threatscope/
```

## Getting Help

### Resources

- Project Documentation: `docs/`
- API Documentation: `n8n_workflows.md`
- Example Workflows: `examples/`
- Sample Data: `data/sample_indicators.csv`

### Support

- Check logs: `logs/threatscope.log`
- Review configuration: `config.py`
- Test individual components
- Check API status pages

### Common Questions

**Q: Can I use this in production?**
A: This is designed for educational purposes. For production, add authentication, HTTPS, and proper security measures.

**Q: How many indicators can I process?**
A: Limited by API rate limits. Free tiers allow hundreds to thousands per day.

**Q: Can I add more OSINT sources?**
A: Yes! Extend `osint_enrichment.py` with new provider classes.

**Q: Is internet required?**
A: Yes, for API calls. Cached data works offline.

## Next Steps

1. ✅ Complete installation
2. ✅ Configure API keys
3. ✅ Test with sample data
4. 📚 Review documentation
5. 🔬 Process real indicators
6. 📊 Analyze results in dashboard
7. 🤖 Set up n8n automation (optional)
8. 📝 Document findings for your project
