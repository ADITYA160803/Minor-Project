"""
OSINT CTI Platform - OSINT Enrichment Module
Integrates free OSINT sources: AbuseIPDB, AlienVault OTX, and threat feeds
"""

import time
import requests
from typing import Dict, List, Optional
from datetime import datetime
import json


class OSINTEnrichment:
    """
    Enriches indicators using free OSINT sources with rate limiting
    """
    
    def __init__(self, config: Dict = None):
        """
        Initialize OSINT enrichment
        
        Args:
            config: Dictionary with API keys and settings
        """
        self.config = config or {}
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'OSINT-CTI-Platform/1.0 (Educational/Research)'
        })
        
        # Rate limiting
        self.last_request_time = {}
        self.min_request_interval = 1.0  # seconds between requests
        
    def _rate_limit(self, source: str):
        """Implement rate limiting per source"""
        if source in self.last_request_time:
            elapsed = time.time() - self.last_request_time[source]
            if elapsed < self.min_request_interval:
                time.sleep(self.min_request_interval - elapsed)
        
        self.last_request_time[source] = time.time()
    
    def enrich_abuseipdb(self, ip: str, api_key: Optional[str] = None) -> Dict:
        """
        Enrich IP using AbuseIPDB
        
        Args:
            ip: IP address to check
            api_key: AbuseIPDB API key (optional)
            
        Returns:
            Enrichment data dictionary
        """
        result = {
            'source': 'abuseipdb',
            'timestamp': datetime.utcnow().isoformat(),
            'indicator': ip,
            'success': False,
            'data': {},
            'error': None
        }
        
        # Skip if no API key
        api_key = api_key or self.config.get('abuseipdb_api_key')
        if not api_key:
            result['error'] = 'No API key provided'
            return result
        
        try:
            self._rate_limit('abuseipdb')
            
            url = 'https://api.abuseipdb.com/api/v2/check'
            headers = {
                'Key': api_key,
                'Accept': 'application/json'
            }
            params = {
                'ipAddress': ip,
                'maxAgeInDays': 90,
                'verbose': True
            }
            
            response = self.session.get(url, headers=headers, params=params, timeout=10)
            
            if response.status_code == 200:
                data = response.json().get('data', {})
                result['success'] = True
                result['data'] = {
                    'abuse_confidence_score': data.get('abuseConfidenceScore', 0),
                    'is_whitelisted': data.get('isWhitelisted', False),
                    'total_reports': data.get('totalReports', 0),
                    'num_distinct_users': data.get('numDistinctUsers', 0),
                    'country_code': data.get('countryCode', 'Unknown'),
                    'usage_type': data.get('usageType', 'Unknown'),
                    'isp': data.get('isp', 'Unknown'),
                    'domain': data.get('domain', 'Unknown'),
                    'is_tor': data.get('isTor', False),
                    'last_reported_at': data.get('lastReportedAt')
                }
            else:
                result['error'] = f"HTTP {response.status_code}: {response.text}"
        
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def enrich_alienvault_otx(self, indicator: str, indicator_type: str) -> Dict:
        """
        Enrich indicator using AlienVault OTX (Open Threat Exchange)
        
        Args:
            indicator: IP address or domain
            indicator_type: 'ip' or 'domain'
            
        Returns:
            Enrichment data dictionary
        """
        result = {
            'source': 'alienvault_otx',
            'timestamp': datetime.utcnow().isoformat(),
            'indicator': indicator,
            'success': False,
            'data': {},
            'error': None
        }
        
        try:
            self._rate_limit('alienvault_otx')
            
            # AlienVault OTX provides free public API
            if indicator_type == 'ip':
                url = f'https://otx.alienvault.com/api/v1/indicators/IPv4/{indicator}/general'
            elif indicator_type == 'domain':
                url = f'https://otx.alienvault.com/api/v1/indicators/domain/{indicator}/general'
            else:
                result['error'] = 'Unsupported indicator type'
                return result
            
            response = self.session.get(url, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                result['success'] = True
                result['data'] = {
                    'pulse_count': data.get('pulse_info', {}).get('count', 0),
                    'pulses': data.get('pulse_info', {}).get('pulses', [])[:5],  # Top 5 pulses
                    'reputation': data.get('reputation', 0),
                    'asn': data.get('asn', 'Unknown'),
                    'country_code': data.get('country_code', 'Unknown'),
                    'city': data.get('city', 'Unknown'),
                    'continent_code': data.get('continent_code', 'Unknown')
                }
            elif response.status_code == 404:
                result['success'] = True
                result['data'] = {'pulse_count': 0, 'message': 'No data found'}
            else:
                result['error'] = f"HTTP {response.status_code}"
        
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def enrich_threatfox(self, indicator: str, indicator_type: str) -> Dict:
        """
        Enrich indicator using ThreatFox (abuse.ch)
        
        Args:
            indicator: IP address or domain
            indicator_type: 'ip' or 'domain'
            
        Returns:
            Enrichment data dictionary
        """
        result = {
            'source': 'threatfox',
            'timestamp': datetime.utcnow().isoformat(),
            'indicator': indicator,
            'success': False,
            'data': {},
            'error': None
        }
        
        try:
            self._rate_limit('threatfox')
            
            url = 'https://threatfox-api.abuse.ch/api/v1/'
            
            # Map indicator type
            ioc_type_map = {
                'ip': 'ip:port',
                'domain': 'domain'
            }
            
            if indicator_type not in ioc_type_map:
                result['error'] = 'Unsupported indicator type'
                return result
            
            payload = {
                'query': 'search_ioc',
                'search_term': indicator
            }
            
            response = self.session.post(url, json=payload, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                
                if data.get('query_status') == 'ok':
                    iocs = data.get('data', [])
                    result['success'] = True
                    result['data'] = {
                        'total_iocs': len(iocs),
                        'malware_families': list(set([ioc.get('malware') for ioc in iocs if ioc.get('malware')])),
                        'threat_types': list(set([ioc.get('threat_type') for ioc in iocs if ioc.get('threat_type')])),
                        'confidence_levels': [ioc.get('confidence_level') for ioc in iocs],
                        'recent_iocs': iocs[:3]  # Top 3 recent IOCs
                    }
                elif data.get('query_status') == 'no_result':
                    result['success'] = True
                    result['data'] = {'total_iocs': 0, 'message': 'No threats found'}
                else:
                    result['error'] = 'Query failed'
            else:
                result['error'] = f"HTTP {response.status_code}"
        
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def enrich_urlhaus(self, domain: str) -> Dict:
        """
        Enrich domain using URLhaus (abuse.ch)
        
        Args:
            domain: Domain to check
            
        Returns:
            Enrichment data dictionary
        """
        result = {
            'source': 'urlhaus',
            'timestamp': datetime.utcnow().isoformat(),
            'indicator': domain,
            'success': False,
            'data': {},
            'error': None
        }
        
        try:
            self._rate_limit('urlhaus')
            
            url = 'https://urlhaus-api.abuse.ch/v1/host/'
            payload = {'host': domain}
            
            response = self.session.post(url, data=payload, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                
                if data.get('query_status') == 'ok':
                    urls = data.get('urls', [])
                    result['success'] = True
                    result['data'] = {
                        'total_urls': data.get('urlhaus_reference'),
                        'url_count': len(urls),
                        'malware_families': list(set([url.get('tags', ['Unknown'])[0] for url in urls if url.get('tags')])),
                        'recent_urls': urls[:3]  # Top 3 recent URLs
                    }
                elif data.get('query_status') == 'no_results':
                    result['success'] = True
                    result['data'] = {'url_count': 0, 'message': 'No malicious URLs found'}
                else:
                    result['error'] = data.get('query_status')
            else:
                result['error'] = f"HTTP {response.status_code}"
        
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def enrich_indicator(self, indicator: str, indicator_type: str, 
                        sources: List[str] = None) -> Dict:
        """
        Enrich indicator using multiple OSINT sources
        
        Args:
            indicator: IP or domain to enrich
            indicator_type: 'ip' or 'domain'
            sources: List of sources to use (default: all applicable)
            
        Returns:
            Combined enrichment results
        """
        results = {
            'indicator': indicator,
            'type': indicator_type,
            'enrichment_timestamp': datetime.utcnow().isoformat(),
            'sources': []
        }
        
        # Determine applicable sources
        if sources is None:
            if indicator_type == 'ip':
                sources = ['abuseipdb', 'alienvault_otx', 'threatfox']
            elif indicator_type == 'domain':
                sources = ['alienvault_otx', 'threatfox', 'urlhaus']
            else:
                sources = []
        
        # Enrich with each source
        for source in sources:
            if source == 'abuseipdb' and indicator_type == 'ip':
                result = self.enrich_abuseipdb(indicator)
                results['sources'].append(result)
            
            elif source == 'alienvault_otx':
                result = self.enrich_alienvault_otx(indicator, indicator_type)
                results['sources'].append(result)
            
            elif source == 'threatfox':
                result = self.enrich_threatfox(indicator, indicator_type)
                results['sources'].append(result)
            
            elif source == 'urlhaus' and indicator_type == 'domain':
                result = self.enrich_urlhaus(indicator)
                results['sources'].append(result)
        
        return results


# Example usage
if __name__ == "__main__":
    enrichment = OSINTEnrichment()
    
    # Test IP enrichment (without API key for demonstration)
    print("Testing IP enrichment...")
    result = enrichment.enrich_indicator('8.8.8.8', 'ip', sources=['alienvault_otx'])
    print(json.dumps(result, indent=2))
    
    # Test domain enrichment
    print("\nTesting domain enrichment...")
    result = enrichment.enrich_indicator('example.com', 'domain', sources=['alienvault_otx'])
    print(json.dumps(result, indent=2))
