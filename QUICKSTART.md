# 🚀 Quick Start Guide - OSINT CTI Platform

## ⚡ 5-Minute Setup

### Step 1: Install (2 minutes)
```bash
# Clone/download the project
cd cti_platform

# Install dependencies
pip install -r requirements.txt
```

### Step 2: Test (1 minute)
```bash
# Verify installation
python tests/test_suite.py

# Expected: ✅ All tests passed!
```

### Step 3: Run Demo (2 minutes)
```bash
# Interactive demonstration
python demo.py

# OR start the dashboard
streamlit run src/dashboard.py
```

## 📊 Dashboard Access

Once started, open your browser to:
```
http://localhost:8501
```

## 🎯 Common Tasks

### Analyze Indicators via Dashboard
1. Click "Analyze Indicators" in sidebar
2. Enter indicators (one per line)
3. Click "Analyze"
4. View results and recommendations

### Process CSV File
1. Create CSV with columns: `indicator`, `type`
2. Upload via dashboard OR use Python:
```python
from src.pipeline import CTIPipeline
pipeline = CTIPipeline()
results = pipeline.process_csv('your_file.csv')
```

### Lookup Specific Indicator
1. Click "Indicator Lookup" in sidebar
2. Enter IP or domain
3. View complete threat profile

## 🔑 Optional: Add API Keys (Recommended)

For better enrichment results:

1. Get free AbuseIPDB key: https://www.abuseipdb.com/
2. Copy config template:
```bash
cp config/config_example.py config/config.py
```
3. Edit `config/config.py` and add your key
4. Restart dashboard

## 📚 Learning Path

### Beginners
1. Read the README.md
2. Run the demo: `python demo.py`
3. Try the dashboard with sample data
4. Read the academic documentation

### Intermediate
1. Explore the source code in `src/`
2. Modify scoring weights in `scoring.py`
3. Add custom OSINT sources in `enrichment.py`
4. Create custom visualizations

### Advanced
1. Integrate with your SIEM
2. Build custom workflows
3. Extend with ML-based scoring
4. Deploy in production environment

## 🎓 For Academic Projects

**Viva Presentation Tips:**
1. Start with the dashboard demo
2. Explain the architecture diagram
3. Show the scoring methodology
4. Discuss ethical considerations
5. Demonstrate test results
6. Explain future enhancements

**Key Points to Emphasize:**
- Multi-source intelligence correlation
- Defensive-only design
- Real-world applicability
- Comprehensive testing
- Scalable architecture

## 🆘 Troubleshooting

**Dashboard won't start:**
```bash
pip install --upgrade streamlit
streamlit run src/dashboard.py
```

**"No module named X" errors:**
```bash
pip install -r requirements.txt --force-reinstall
```

**Slow enrichment:**
- Add API keys in config
- Or set `skip_enrichment=True` for testing

**Database locked:**
```bash
rm cti_platform.db
# Restart dashboard
```

## 📞 Get Help

- Check README.md for detailed docs
- Review test_suite.py for examples
- Read inline code comments
- Open GitHub issue

## ⭐ Pro Tips

1. **Use Test Indicators First**: Start with benign indicators like 8.8.8.8
2. **Enable Caching**: API results are cached in the database
3. **Monitor Rate Limits**: Free APIs have daily limits
4. **Backup Database**: Copy `cti_platform.db` regularly
5. **Export Results**: Use dashboard export features

---

**Ready to start?** Run:
```bash
python demo.py
```

Or jump straight to the dashboard:
```bash
streamlit run src/dashboard.py
```

Good luck with your CTI analysis! 🛡️
