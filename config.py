# config.py
# Configuration file for ThreatScope CTI Platform

import os
from pathlib import Path

# Project Directories
BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
LOGS_DIR = BASE_DIR / "logs"
CACHE_DIR = BASE_DIR / "cache"
OUTPUT_DIR = BASE_DIR / "output"

# Create directories if they don't exist
for directory in [DATA_DIR, LOGS_DIR, CACHE_DIR, OUTPUT_DIR]:
    directory.mkdir(exist_ok=True)

# Database Configuration
DATABASE_PATH = DATA_DIR / "threatscope.db"

# API Configuration - FREE TIER
# NOTE: Students must register for FREE API keys at:
# - AbuseIPDB: https://www.abuseipdb.com/api
# - AlienVault OTX: https://otx.alienvault.com/api

OSINT_APIS = {
    "abuseipdb": {
        "enabled": True,
        "api_key": os.getenv("ABUSEIPDB_API_KEY", "YOUR_ABUSEIPDB_KEY_HERE"),
        "base_url": "https://api.abuseipdb.com/api/v2",
        "rate_limit": 1000,  # requests per day (free tier)
        "timeout": 10,
    },
    "alienvault_otx": {
        "enabled": True,
        "api_key": os.getenv("OTX_API_KEY", "YOUR_OTX_KEY_HERE"),
        "base_url": "https://otx.alienvault.com/api/v1",
        "rate_limit": 10000,  # requests per hour (free tier)
        "timeout": 15,
    },
    "virustotal": {
        "enabled": False,  # Optional - requires separate API key
        "api_key": os.getenv("VT_API_KEY", ""),
        "base_url": "https://www.virustotal.com/api/v3",
        "rate_limit": 500,  # requests per day (free tier)
        "timeout": 10,
    }
}

# Scoring Configuration
SCORING_WEIGHTS = {
    "abuse_score": 0.4,      # AbuseIPDB confidence score
    "malicious_votes": 0.3,  # Community votes
    "threat_categories": 0.2, # Number of threat categories
    "recency": 0.1,          # How recent the threat is
}

SEVERITY_THRESHOLDS = {
    "critical": 80,
    "high": 60,
    "medium": 40,
    "low": 0,
}

CONFIDENCE_THRESHOLDS = {
    "high": 75,
    "medium": 50,
    "low": 0,
}

# Indicator Types
SUPPORTED_INDICATOR_TYPES = [
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "hash_md5",
    "hash_sha1",
    "hash_sha256",
]

# Cache Configuration
CACHE_EXPIRY = {
    "ip_reputation": 86400,      # 24 hours
    "domain_reputation": 86400,  # 24 hours
    "threat_intelligence": 43200, # 12 hours
}

# Dashboard Configuration
DASHBOARD_CONFIG = {
    "title": "ThreatScope - Cyber Threat Intelligence Platform",
    "theme": "light",
    "max_records_display": 1000,
    "refresh_interval": 300,  # 5 minutes
    "timezone": "UTC",
}

# Logging Configuration
LOGGING_CONFIG = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "standard": {
            "format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
        },
        "detailed": {
            "format": "%(asctime)s - %(name)s - %(levelname)s - %(filename)s:%(lineno)d - %(message)s"
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "level": "INFO",
            "formatter": "standard",
            "stream": "ext://sys.stdout",
        },
        "file": {
            "class": "logging.handlers.RotatingFileHandler",
            "level": "DEBUG",
            "formatter": "detailed",
            "filename": str(LOGS_DIR / "threatscope.log"),
            "maxBytes": 10485760,  # 10MB
            "backupCount": 5,
        },
    },
    "loggers": {
        "": {
            "level": "INFO",
            "handlers": ["console", "file"],
        },
    },
}

# Alert Configuration
ALERT_CONFIG = {
    "enabled": True,
    "email_notifications": False,  # Set to True to enable email alerts
    "smtp_server": "smtp.gmail.com",
    "smtp_port": 587,
    "sender_email": os.getenv("ALERT_EMAIL", ""),
    "sender_password": os.getenv("ALERT_PASSWORD", ""),
    "recipient_emails": [],
    "alert_thresholds": {
        "critical_count": 5,  # Alert if 5+ critical indicators
        "high_risk_score": 85,  # Alert if any indicator scores >= 85
    },
}

# Sample Data Configuration
SAMPLE_DATA_CONFIG = {
    "benign_ips": [
        "8.8.8.8",  # Google DNS
        "1.1.1.1",  # Cloudflare DNS
        "208.67.222.222",  # OpenDNS
    ],
    "suspicious_ips": [
        # These are known malicious IPs from public threat feeds
        # Used for testing purposes only
    ],
    "benign_domains": [
        "google.com",
        "github.com",
        "stackoverflow.com",
    ],
}

# Feature Flags
FEATURES = {
    "geolocation": True,
    "whois_lookup": False,  # Disabled to avoid rate limits
    "historical_analysis": True,
    "threat_hunting": True,
    "automated_blocking": False,  # Always False - defensive only
}

# Export Configuration
EXPORT_FORMATS = ["csv", "json", "html", "pdf"]

# N8N Workflow Configuration
N8N_CONFIG = {
    "webhook_url": os.getenv("N8N_WEBHOOK_URL", "http://localhost:5678/webhook/threatscope"),
    "enabled": False,  # Enable when n8n is set up
}

# Rate Limiting
RATE_LIMIT_CONFIG = {
    "requests_per_minute": 10,
    "requests_per_hour": 500,
    "backoff_factor": 2,
    "max_retries": 3,
}

# Validation
def validate_config():
    """Validate configuration settings"""
    errors = []
    
    # Check API keys
    if OSINT_APIS["abuseipdb"]["enabled"]:
        if OSINT_APIS["abuseipdb"]["api_key"] == "YOUR_ABUSEIPDB_KEY_HERE":
            errors.append("AbuseIPDB API key not configured")
    
    if OSINT_APIS["alienvault_otx"]["enabled"]:
        if OSINT_APIS["alienvault_otx"]["api_key"] == "YOUR_OTX_KEY_HERE":
            errors.append("AlienVault OTX API key not configured")
    
    # Check directories
    for directory in [DATA_DIR, LOGS_DIR, CACHE_DIR, OUTPUT_DIR]:
        if not directory.exists():
            errors.append(f"Directory does not exist: {directory}")
    
    return errors

if __name__ == "__main__":
    # Validate configuration when run directly
    errors = validate_config()
    if errors:
        print("Configuration Errors:")
        for error in errors:
            print(f"  - {error}")
    else:
        print("Configuration validated successfully!")
        print(f"Database: {DATABASE_PATH}")
        print(f"Data Directory: {DATA_DIR}")
        print(f"Enabled APIs: {[k for k, v in OSINT_APIS.items() if v['enabled']]}")
