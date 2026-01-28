# osint_enrichment.py
# OSINT enrichment engine for ThreatScope

import requests
import time
import logging
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from abc import ABC, abstractmethod
import hashlib
from config import OSINT_APIS, CACHE_DIR

logger = logging.getLogger(__name__)


class RateLimiter:
    """Simple rate limiter for API calls"""
    
    def __init__(self, max_calls: int, time_window: int = 60):
        """
        Args:
            max_calls: Maximum number of calls allowed
            time_window: Time window in seconds
        """
        self.max_calls = max_calls
        self.time_window = time_window
        self.calls = []
    
    def wait_if_needed(self):
        """Wait if rate limit would be exceeded"""
        now = time.time()
        
        # Remove old calls outside time window
        self.calls = [call_time for call_time in self.calls 
                      if now - call_time < self.time_window]
        
        if len(self.calls) >= self.max_calls:
            sleep_time = self.time_window - (now - self.calls[0]) + 1
            if sleep_time > 0:
                logger.warning(f"Rate limit reached, sleeping for {sleep_time:.1f}s")
                time.sleep(sleep_time)
                self.calls = []
        
        self.calls.append(now)


class OSINTProvider(ABC):
    """Abstract base class for OSINT providers"""
    
    def __init__(self, api_key: str, base_url: str, rate_limit: int):
        self.api_key = api_key
        self.base_url = base_url
        self.rate_limiter = RateLimiter(max_calls=rate_limit // 60)  # Per minute
        self.session = requests.Session()
        self.cache_dir = CACHE_DIR / self.__class__.__name__.lower()
        self.cache_dir.mkdir(exist_ok=True)
    
    def _get_cache_path(self, indicator: str) -> str:
        """Get cache file path for indicator"""
        cache_key = hashlib.md5(indicator.encode()).hexdigest()
        return str(self.cache_dir / f"{cache_key}.json")
    
    def _read_cache(self, indicator: str, max_age_hours: int = 24) -> Optional[Dict]:
        """Read from cache if not expired"""
        cache_path = self._get_cache_path(indicator)
        
        try:
            with open(cache_path, 'r') as f:
                cache_data = json.load(f)
            
            cached_time = datetime.fromisoformat(cache_data['cached_at'])
            age = datetime.utcnow() - cached_time
            
            if age < timedelta(hours=max_age_hours):
                logger.debug(f"Cache hit for {indicator}")
                return cache_data['data']
            else:
                logger.debug(f"Cache expired for {indicator}")
                return None
        
        except (FileNotFoundError, json.JSONDecodeError, KeyError):
            return None
    
    def _write_cache(self, indicator: str, data: Dict):
        """Write to cache"""
        cache_path = self._get_cache_path(indicator)
        
        cache_data = {
            'indicator': indicator,
            'cached_at': datetime.utcnow().isoformat(),
            'data': data
        }
        
        with open(cache_path, 'w') as f:
            json.dump(cache_data, f, indent=2)
    
    @abstractmethod
    def enrich_ip(self, ip: str) -> Dict[str, Any]:
        """Enrich IP address"""
        pass
    
    @abstractmethod
    def enrich_domain(self, domain: str) -> Dict[str, Any]:
        """Enrich domain"""
        pass
    
    def enrich(self, indicator: str, indicator_type: str) -> Dict[str, Any]:
        """
        Enrich indicator based on type
        
        Returns:
            Dictionary with enrichment data
        """
        # Check cache first
        cached = self._read_cache(indicator)
        if cached:
            return cached
        
        # Rate limiting
        self.rate_limiter.wait_if_needed()
        
        # Enrich based on type
        try:
            if indicator_type == 'ipv4':
                result = self.enrich_ip(indicator)
            elif indicator_type == 'domain':
                result = self.enrich_domain(indicator)
            else:
                result = {'error': f'Unsupported indicator type: {indicator_type}'}
            
            # Cache result
            if 'error' not in result:
                self._write_cache(indicator, result)
            
            return result
        
        except Exception as e:
            logger.error(f"Error enriching {indicator}: {e}")
            return {'error': str(e)}


class AbuseIPDBProvider(OSINTProvider):
    """AbuseIPDB OSINT provider"""
    
    def __init__(self):
        config = OSINT_APIS['abuseipdb']
        super().__init__(
            api_key=config['api_key'],
            base_url=config['base_url'],
            rate_limit=config['rate_limit']
        )
        self.session.headers.update({
            'Key': self.api_key,
            'Accept': 'application/json'
        })
    
    def enrich_ip(self, ip: str) -> Dict[str, Any]:
        """
        Enrich IP using AbuseIPDB
        
        API Docs: https://docs.abuseipdb.com/#check-endpoint
        """
        url = f"{self.base_url}/check"
        params = {
            'ipAddress': ip,
            'maxAgeInDays': 90,
            'verbose': True
        }
        
        try:
            response = self.session.get(url, params=params, timeout=10)
            response.raise_for_status()
            
            data = response.json()
            
            if 'data' in data:
                ip_data = data['data']
                
                return {
                    'source': 'abuseipdb',
                    'ip': ip,
                    'abuse_confidence_score': ip_data.get('abuseConfidenceScore', 0),
                    'country_code': ip_data.get('countryCode', ''),
                    'usage_type': ip_data.get('usageType', ''),
                    'isp': ip_data.get('isp', ''),
                    'domain': ip_data.get('domain', ''),
                    'is_whitelisted': ip_data.get('isWhitelisted', False),
                    'is_tor': ip_data.get('isTor', False),
                    'total_reports': ip_data.get('totalReports', 0),
                    'num_distinct_users': ip_data.get('numDistinctUsers', 0),
                    'last_reported_at': ip_data.get('lastReportedAt', ''),
                    'reports': ip_data.get('reports', []),
                    'malicious': ip_data.get('abuseConfidenceScore', 0) > 50,
                    'queried_at': datetime.utcnow().isoformat()
                }
            else:
                return {'error': 'Invalid API response', 'response': data}
        
        except requests.exceptions.RequestException as e:
            logger.error(f"AbuseIPDB API error for {ip}: {e}")
            return {'error': str(e)}
    
    def enrich_domain(self, domain: str) -> Dict[str, Any]:
        """AbuseIPDB doesn't support domain lookups directly"""
        return {'error': 'Domain lookup not supported by AbuseIPDB'}


class AlienVaultOTXProvider(OSINTProvider):
    """AlienVault OTX OSINT provider"""
    
    def __init__(self):
        config = OSINT_APIS['alienvault_otx']
        super().__init__(
            api_key=config['api_key'],
            base_url=config['base_url'],
            rate_limit=config['rate_limit']
        )
        self.session.headers.update({
            'X-OTX-API-KEY': self.api_key,
            'Accept': 'application/json'
        })
    
    def enrich_ip(self, ip: str) -> Dict[str, Any]:
        """
        Enrich IP using AlienVault OTX
        
        API Docs: https://otx.alienvault.com/api
        """
        sections = ['general', 'reputation', 'geo', 'malware', 'url_list', 'passive_dns']
        enrichment_data = {
            'source': 'alienvault_otx',
            'ip': ip,
            'queried_at': datetime.utcnow().isoformat()
        }
        
        try:
            # Get general info
            url = f"{self.base_url}/indicators/IPv4/{ip}/general"
            response = self.session.get(url, timeout=15)
            response.raise_for_status()
            general = response.json()
            
            enrichment_data['pulse_count'] = general.get('pulse_info', {}).get('count', 0)
            enrichment_data['pulses'] = general.get('pulse_info', {}).get('pulses', [])[:5]  # Top 5
            enrichment_data['validation'] = general.get('validation', [])
            
            # Get reputation
            url = f"{self.base_url}/indicators/IPv4/{ip}/reputation"
            response = self.session.get(url, timeout=15)
            if response.status_code == 200:
                reputation = response.json()
                enrichment_data['reputation'] = reputation.get('reputation', {})
                enrichment_data['threat_score'] = reputation.get('reputation', {}).get('threat_score', 0)
            
            # Get geo info
            url = f"{self.base_url}/indicators/IPv4/{ip}/geo"
            response = self.session.get(url, timeout=15)
            if response.status_code == 200:
                geo = response.json()
                enrichment_data['country_code'] = geo.get('country_code', '')
                enrichment_data['country_name'] = geo.get('country_name', '')
                enrichment_data['city'] = geo.get('city', '')
                enrichment_data['latitude'] = geo.get('latitude', 0)
                enrichment_data['longitude'] = geo.get('longitude', 0)
            
            # Determine if malicious
            pulse_count = enrichment_data.get('pulse_count', 0)
            threat_score = enrichment_data.get('threat_score', 0)
            enrichment_data['malicious'] = pulse_count > 0 or threat_score > 3
            
            return enrichment_data
        
        except requests.exceptions.RequestException as e:
            logger.error(f"AlienVault OTX API error for {ip}: {e}")
            return {'error': str(e)}
    
    def enrich_domain(self, domain: str) -> Dict[str, Any]:
        """Enrich domain using AlienVault OTX"""
        enrichment_data = {
            'source': 'alienvault_otx',
            'domain': domain,
            'queried_at': datetime.utcnow().isoformat()
        }
        
        try:
            # Get general info
            url = f"{self.base_url}/indicators/domain/{domain}/general"
            response = self.session.get(url, timeout=15)
            response.raise_for_status()
            general = response.json()
            
            enrichment_data['pulse_count'] = general.get('pulse_info', {}).get('count', 0)
            enrichment_data['pulses'] = general.get('pulse_info', {}).get('pulses', [])[:5]
            enrichment_data['validation'] = general.get('validation', [])
            
            # Get malware info
            url = f"{self.base_url}/indicators/domain/{domain}/malware"
            response = self.session.get(url, timeout=15)
            if response.status_code == 200:
                malware = response.json()
                enrichment_data['malware_samples'] = malware.get('data', [])[:5]
                enrichment_data['malware_count'] = len(malware.get('data', []))
            
            # Determine if malicious
            pulse_count = enrichment_data.get('pulse_count', 0)
            malware_count = enrichment_data.get('malware_count', 0)
            enrichment_data['malicious'] = pulse_count > 0 or malware_count > 0
            
            return enrichment_data
        
        except requests.exceptions.RequestException as e:
            logger.error(f"AlienVault OTX API error for {domain}: {e}")
            return {'error': str(e)}


class EnrichmentEngine:
    """Orchestrates enrichment across multiple OSINT providers"""
    
    def __init__(self):
        self.providers = []
        
        # Initialize enabled providers
        if OSINT_APIS['abuseipdb']['enabled']:
            try:
                self.providers.append(AbuseIPDBProvider())
                logger.info("AbuseIPDB provider initialized")
            except Exception as e:
                logger.error(f"Failed to initialize AbuseIPDB: {e}")
        
        if OSINT_APIS['alienvault_otx']['enabled']:
            try:
                self.providers.append(AlienVaultOTXProvider())
                logger.info("AlienVault OTX provider initialized")
            except Exception as e:
                logger.error(f"Failed to initialize AlienVault OTX: {e}")
    
    def enrich_indicator(self, indicator: str, indicator_type: str) -> Dict[str, Any]:
        """
        Enrich indicator using all available providers
        
        Returns:
            Dictionary with aggregated enrichment data from all providers
        """
        results = {
            'indicator': indicator,
            'indicator_type': indicator_type,
            'enriched_at': datetime.utcnow().isoformat(),
            'providers': {}
        }
        
        for provider in self.providers:
            provider_name = provider.__class__.__name__.replace('Provider', '').lower()
            
            try:
                logger.info(f"Enriching {indicator} with {provider_name}")
                enrichment = provider.enrich(indicator, indicator_type)
                results['providers'][provider_name] = enrichment
            except Exception as e:
                logger.error(f"Error with provider {provider_name}: {e}")
                results['providers'][provider_name] = {'error': str(e)}
        
        return results
    
    def enrich_batch(self, indicators: List[Dict[str, str]], 
                     max_concurrent: int = 5) -> List[Dict[str, Any]]:
        """
        Enrich multiple indicators
        
        Args:
            indicators: List of dicts with 'indicator' and 'indicator_type' keys
            max_concurrent: Maximum concurrent enrichments
        
        Returns:
            List of enrichment results
        """
        results = []
        
        for i, ind in enumerate(indicators):
            logger.info(f"Enriching indicator {i+1}/{len(indicators)}: {ind['indicator']}")
            result = self.enrich_indicator(ind['indicator'], ind['indicator_type'])
            results.append(result)
            
            # Small delay between batches to be respectful of API limits
            if (i + 1) % max_concurrent == 0:
                time.sleep(2)
        
        return results


if __name__ == "__main__":
    # Test enrichment
    logging.basicConfig(level=logging.INFO)
    
    # Test with sample indicators
    engine = EnrichmentEngine()
    
    test_indicators = [
        {'indicator': '8.8.8.8', 'indicator_type': 'ipv4'},
        {'indicator': 'google.com', 'indicator_type': 'domain'},
    ]
    
    print("\nTesting Enrichment Engine:")
    for ind in test_indicators:
        print(f"\n{'='*60}")
        print(f"Enriching: {ind['indicator']} ({ind['indicator_type']})")
        print('='*60)
        
        result = engine.enrich_indicator(ind['indicator'], ind['indicator_type'])
        
        for provider, data in result['providers'].items():
            print(f"\n{provider.upper()}:")
            if 'error' in data:
                print(f"  Error: {data['error']}")
            else:
                for key, value in data.items():
                    if key not in ['reports', 'pulses', 'raw_data']:
                        print(f"  {key}: {value}")
