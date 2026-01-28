"""
OSINT CTI Platform - Intelligence Correlation Module
Correlates and analyzes enrichment data from multiple OSINT sources
"""

from typing import Dict, List
from datetime import datetime
import statistics


class IntelligenceCorrelation:
    """
    Correlates intelligence from multiple OSINT sources to build
    comprehensive threat profiles
    """
    
    def __init__(self):
        self.threat_categories = {
            'malware': ['malware', 'botnet', 'trojan', 'ransomware', 'rat'],
            'phishing': ['phishing', 'credential', 'fake'],
            'scanning': ['scan', 'probe', 'reconnaissance'],
            'exploit': ['exploit', 'vulnerability', 'cve'],
            'c2': ['c2', 'command', 'control', 'backdoor'],
            'spam': ['spam', 'email'],
            'ddos': ['ddos', 'dos', 'attack']
        }
    
    def correlate_enrichment(self, enrichment_data: Dict) -> Dict:
        """
        Correlate enrichment data from multiple sources
        
        Args:
            enrichment_data: Dict containing enrichment results from multiple sources
            
        Returns:
            Correlated intelligence profile
        """
        correlation = {
            'indicator': enrichment_data.get('indicator'),
            'type': enrichment_data.get('type'),
            'correlation_timestamp': datetime.utcnow().isoformat(),
            'sources_checked': 0,
            'sources_with_data': 0,
            'threat_signals': [],
            'geolocation': {},
            'reputation_scores': [],
            'malware_families': [],
            'threat_categories': [],
            'confidence_indicators': {},
            'summary': {}
        }
        
        sources = enrichment_data.get('sources', [])
        correlation['sources_checked'] = len(sources)
        
        # Aggregate data from all sources
        for source_data in sources:
            if not source_data.get('success'):
                continue
            
            correlation['sources_with_data'] += 1
            source_name = source_data.get('source')
            data = source_data.get('data', {})
            
            # Extract threat signals
            self._extract_threat_signals(source_name, data, correlation)
            
            # Extract geolocation
            self._extract_geolocation(source_name, data, correlation)
            
            # Extract reputation scores
            self._extract_reputation(source_name, data, correlation)
            
            # Extract malware families
            self._extract_malware_families(source_name, data, correlation)
        
        # Categorize threats
        correlation['threat_categories'] = self._categorize_threats(correlation)
        
        # Calculate confidence
        correlation['confidence_indicators'] = self._calculate_confidence(correlation)
        
        # Generate summary
        correlation['summary'] = self._generate_summary(correlation)
        
        return correlation
    
    def _extract_threat_signals(self, source: str, data: Dict, correlation: Dict):
        """Extract threat signals from source data"""
        signals = []
        
        if source == 'abuseipdb':
            abuse_score = data.get('abuse_confidence_score', 0)
            total_reports = data.get('total_reports', 0)
            
            if abuse_score > 0:
                signals.append({
                    'source': source,
                    'signal': 'abuse_reports',
                    'value': abuse_score,
                    'context': f"{total_reports} reports"
                })
            
            if data.get('is_tor'):
                signals.append({
                    'source': source,
                    'signal': 'tor_exit_node',
                    'value': True
                })
        
        elif source == 'alienvault_otx':
            pulse_count = data.get('pulse_count', 0)
            
            if pulse_count > 0:
                signals.append({
                    'source': source,
                    'signal': 'threat_pulses',
                    'value': pulse_count,
                    'context': f"{pulse_count} threat intelligence pulses"
                })
        
        elif source == 'threatfox':
            ioc_count = data.get('total_iocs', 0)
            
            if ioc_count > 0:
                signals.append({
                    'source': source,
                    'signal': 'malicious_iocs',
                    'value': ioc_count,
                    'context': f"{ioc_count} malicious indicators"
                })
        
        elif source == 'urlhaus':
            url_count = data.get('url_count', 0)
            
            if url_count > 0:
                signals.append({
                    'source': source,
                    'signal': 'malicious_urls',
                    'value': url_count,
                    'context': f"{url_count} malicious URLs"
                })
        
        correlation['threat_signals'].extend(signals)
    
    def _extract_geolocation(self, source: str, data: Dict, correlation: Dict):
        """Extract and merge geolocation data"""
        geo = correlation['geolocation']
        
        if source == 'abuseipdb':
            if data.get('country_code') and data.get('country_code') != 'Unknown':
                geo['country_code'] = data.get('country_code')
                geo['isp'] = data.get('isp', 'Unknown')
                geo['usage_type'] = data.get('usage_type', 'Unknown')
        
        elif source == 'alienvault_otx':
            if data.get('country_code') and data.get('country_code') != 'Unknown':
                if 'country_code' not in geo:
                    geo['country_code'] = data.get('country_code')
                geo['city'] = data.get('city', 'Unknown')
                geo['asn'] = data.get('asn', 'Unknown')
    
    def _extract_reputation(self, source: str, data: Dict, correlation: Dict):
        """Extract reputation scores"""
        if source == 'abuseipdb':
            score = data.get('abuse_confidence_score', 0)
            if score > 0:
                # Normalize to 0-100 scale (already in this scale)
                correlation['reputation_scores'].append({
                    'source': source,
                    'score': score,
                    'scale': '0-100',
                    'interpretation': 'higher=worse'
                })
        
        elif source == 'alienvault_otx':
            reputation = data.get('reputation', 0)
            if reputation != 0:
                correlation['reputation_scores'].append({
                    'source': source,
                    'score': reputation,
                    'scale': 'variable',
                    'interpretation': 'contextual'
                })
    
    def _extract_malware_families(self, source: str, data: Dict, correlation: Dict):
        """Extract malware family associations"""
        if source == 'threatfox':
            families = data.get('malware_families', [])
            correlation['malware_families'].extend(families)
        
        elif source == 'urlhaus':
            families = data.get('malware_families', [])
            correlation['malware_families'].extend(families)
    
    def _categorize_threats(self, correlation: Dict) -> List[str]:
        """Categorize threats based on collected intelligence"""
        categories = set()
        
        # Check malware families
        malware_families = [m.lower() for m in correlation['malware_families']]
        
        for category, keywords in self.threat_categories.items():
            for keyword in keywords:
                # Check in malware families
                if any(keyword in family for family in malware_families):
                    categories.add(category)
                    break
                
                # Check in threat signals
                for signal in correlation['threat_signals']:
                    signal_text = str(signal.get('signal', '')).lower()
                    context_text = str(signal.get('context', '')).lower()
                    
                    if keyword in signal_text or keyword in context_text:
                        categories.add(category)
                        break
        
        return list(categories)
    
    def _calculate_confidence(self, correlation: Dict) -> Dict:
        """Calculate confidence indicators"""
        confidence = {
            'source_agreement': 0.0,
            'data_completeness': 0.0,
            'overall_confidence': 'low'
        }
        
        # Source agreement: how many sources found threats
        total_sources = correlation['sources_checked']
        sources_with_threats = len([s for s in correlation['threat_signals']])
        
        if total_sources > 0:
            confidence['source_agreement'] = min(sources_with_threats / total_sources, 1.0)
        
        # Data completeness: how much data we collected
        data_points = (
            len(correlation['threat_signals']) +
            len(correlation['reputation_scores']) +
            (1 if correlation['geolocation'] else 0) +
            len(correlation['malware_families'])
        )
        
        max_expected_points = total_sources * 2  # Rough estimate
        if max_expected_points > 0:
            confidence['data_completeness'] = min(data_points / max_expected_points, 1.0)
        
        # Overall confidence
        avg_confidence = (confidence['source_agreement'] + confidence['data_completeness']) / 2
        
        if avg_confidence >= 0.7:
            confidence['overall_confidence'] = 'high'
        elif avg_confidence >= 0.4:
            confidence['overall_confidence'] = 'medium'
        else:
            confidence['overall_confidence'] = 'low'
        
        return confidence
    
    def _generate_summary(self, correlation: Dict) -> Dict:
        """Generate intelligence summary"""
        summary = {
            'is_malicious': False,
            'threat_level': 'unknown',
            'primary_categories': [],
            'key_findings': []
        }
        
        # Determine if malicious
        if correlation['threat_signals'] or correlation['malware_families']:
            summary['is_malicious'] = True
        
        # Calculate threat level
        threat_score = 0
        
        # Add points for threat signals
        threat_score += len(correlation['threat_signals']) * 10
        
        # Add points for reputation scores
        if correlation['reputation_scores']:
            # Use AbuseIPDB score if available (most reliable)
            abuse_scores = [r['score'] for r in correlation['reputation_scores'] 
                          if r['source'] == 'abuseipdb']
            if abuse_scores:
                threat_score += max(abuse_scores)
        
        # Add points for malware associations
        threat_score += len(correlation['malware_families']) * 20
        
        # Categorize threat level
        if threat_score >= 70:
            summary['threat_level'] = 'critical'
        elif threat_score >= 50:
            summary['threat_level'] = 'high'
        elif threat_score >= 30:
            summary['threat_level'] = 'medium'
        elif threat_score > 0:
            summary['threat_level'] = 'low'
        else:
            summary['threat_level'] = 'clean'
        
        # Primary categories (top 3)
        summary['primary_categories'] = correlation['threat_categories'][:3]
        
        # Key findings
        if correlation['malware_families']:
            summary['key_findings'].append(
                f"Associated with malware: {', '.join(set(correlation['malware_families'][:3]))}"
            )
        
        if correlation['reputation_scores']:
            high_scores = [r for r in correlation['reputation_scores'] if r.get('score', 0) > 50]
            if high_scores:
                summary['key_findings'].append("High abuse confidence from multiple sources")
        
        if correlation['geolocation'].get('country_code'):
            summary['key_findings'].append(
                f"Located in {correlation['geolocation']['country_code']}"
            )
        
        return summary


# Example usage
if __name__ == "__main__":
    # Mock enrichment data
    mock_enrichment = {
        'indicator': '8.8.8.8',
        'type': 'ip',
        'sources': [
            {
                'source': 'abuseipdb',
                'success': True,
                'data': {
                    'abuse_confidence_score': 75,
                    'total_reports': 50,
                    'country_code': 'US',
                    'isp': 'Google LLC'
                }
            },
            {
                'source': 'alienvault_otx',
                'success': True,
                'data': {
                    'pulse_count': 5,
                    'country_code': 'US'
                }
            }
        ]
    }
    
    correlator = IntelligenceCorrelation()
    result = correlator.correlate_enrichment(mock_enrichment)
    
    import json
    print(json.dumps(result, indent=2))
