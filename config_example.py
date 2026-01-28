# OSINT CTI Platform - Configuration
# Copy this file to config.py and add your API keys

# Optional API keys for enhanced enrichment
# Get free keys from: https://www.abuseipdb.com/
ABUSEIPDB_API_KEY = ""

# AlienVault OTX (free, no key required for basic access)
# Get key from: https://otx.alienvault.com/
ALIENVAULT_OTX_API_KEY = ""

# Database settings
DATABASE_PATH = "cti_platform.db"

# Rate limiting (requests per minute)
RATE_LIMIT_REQUESTS = 60
RATE_LIMIT_PERIOD = 60  # seconds

# Enrichment settings
ENRICHMENT_TIMEOUT = 10  # seconds
ENRICHMENT_RETRY_ATTEMPTS = 3

# Scoring thresholds
RISK_CRITICAL_THRESHOLD = 80
RISK_HIGH_THRESHOLD = 60
RISK_MEDIUM_THRESHOLD = 40
RISK_LOW_THRESHOLD = 20

# Priority calculation weights
WEIGHT_RISK = 0.4
WEIGHT_SEVERITY = 0.3
WEIGHT_CONFIDENCE = 0.3

# Dashboard settings
DASHBOARD_REFRESH_INTERVAL = 300  # seconds
MAX_INDICATORS_DISPLAY = 200

# SOC workflow
SOC_ANALYST_NAME = "Analyst"
ENABLE_ANALYST_ACTIONS = True

# Logging
LOG_LEVEL = "INFO"
LOG_FILE = "cti_platform.log"
