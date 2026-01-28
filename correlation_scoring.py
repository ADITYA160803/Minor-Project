# correlation_scoring.py
# Intelligence correlation and risk scoring for ThreatScope

import logging
import json
from typing import Dict, List, Any, Tuple
from datetime import datetime, timedelta
from config import SCORING_WEIGHTS, SEVERITY_THRESHOLDS, CONFIDENCE_THRESHOLDS

logger = logging.getLogger(__name__)


class ThreatCategories:
    """Threat category mappings and weights"""
    
    CATEGORY_WEIGHTS = {
        # High severity categories
        'malware': 10,
        'ransomware': 10,
        'c2': 9,  # Command & Control
        'botnet': 9,
        'exploit': 9,
        'phishing': 8,
        'apt': 10,  # Advanced Persistent Threat
        
        # Medium severity categories
        'spam': 5,
        'bruteforce': 7,
        'dos': 7,
        'ddos': 8,
        'scanner': 4,
        'suspicious': 5,
        
        # Lower severity categories
        'tor': 3,
        'proxy': 2,
        'vpn': 2,
    }
    
    @staticmethod
    def calculate_category_score(categories: List[str]) -> float:
        """Calculate score based on threat categories"""
        if not categories:
            return 0.0
        
        total_weight = sum(
            ThreatCategories.CATEGORY_WEIGHTS.get(cat.lower(), 5)
            for cat in categories
        )
        
        # Normalize to 0-100 scale
        max_possible = 10 * len(categories)
        return min(100, (total_weight / max_possible) * 100) if max_possible > 0 else 0


class CorrelationEngine:
    """Correlate intelligence from multiple OSINT sources"""
    
    def __init__(self):
        self.correlation_rules = self._load_correlation_rules()
    
    def _load_correlation_rules(self) -> Dict[str, Any]:
        """Load correlation rules for cross-source validation"""
        return {
            'malicious_threshold': {
                'single_source_high_confidence': 80,
                'multi_source_agreement': 2,
                'pulse_count_threshold': 3,
            },
            'confidence_boosters': {
                'multiple_sources_agree': 1.2,
                'recent_activity': 1.15,
                'high_report_count': 1.1,
            },
            'conflict_resolution': 'weighted_average'
        }
    
    def correlate_enrichments(self, enrichment_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Correlate enrichment data from multiple providers
        
        Args:
            enrichment_data: Dictionary containing provider results
        
        Returns:
            Correlated intelligence summary
        """
        correlation = {
            'indicator': enrichment_data.get('indicator', ''),
            'indicator_type': enrichment_data.get('indicator_type', ''),
            'sources_queried': [],
            'sources_with_data': [],
            'malicious_votes': 0,
            'benign_votes': 0,
            'threat_categories': set(),
            'countries': set(),
            'isps': set(),
            'total_reports': 0,
            'pulse_count': 0,
            'reputation_scores': [],
            'confidence_factors': [],
            'raw_data': {}
        }
        
        providers = enrichment_data.get('providers', {})
        
        for provider_name, provider_data in providers.items():
            correlation['sources_queried'].append(provider_name)
            
            if 'error' in provider_data:
                logger.warning(f"Error from {provider_name}: {provider_data['error']}")
                continue
            
            correlation['sources_with_data'].append(provider_name)
            correlation['raw_data'][provider_name] = provider_data
            
            # Extract common fields
            if provider_name == 'abuseipdb':
                self._process_abuseipdb(provider_data, correlation)
            elif provider_name == 'alienvault_otx':
                self._process_alienvault(provider_data, correlation)
        
        # Convert sets to lists for JSON serialization
        correlation['threat_categories'] = list(correlation['threat_categories'])
        correlation['countries'] = list(correlation['countries'])
        correlation['isps'] = list(correlation['isps'])
        
        return correlation
    
    def _process_abuseipdb(self, data: Dict, correlation: Dict):
        """Process AbuseIPDB data"""
        if data.get('malicious', False):
            correlation['malicious_votes'] += 1
        else:
            correlation['benign_votes'] += 1
        
        correlation['total_reports'] += data.get('total_reports', 0)
        
        if data.get('abuse_confidence_score'):
            correlation['reputation_scores'].append({
                'source': 'abuseipdb',
                'score': data['abuse_confidence_score']
            })
        
        if data.get('country_code'):
            correlation['countries'].add(data['country_code'])
        
        if data.get('isp'):
            correlation['isps'].add(data['isp'])
        
        # Extract categories from reports
        reports = data.get('reports', [])
        for report in reports:
            categories = report.get('categories', [])
            for cat_id in categories:
                # Map AbuseIPDB category IDs to names
                cat_name = self._map_abuseipdb_category(cat_id)
                if cat_name:
                    correlation['threat_categories'].add(cat_name)
    
    def _process_alienvault(self, data: Dict, correlation: Dict):
        """Process AlienVault OTX data"""
        if data.get('malicious', False):
            correlation['malicious_votes'] += 1
        else:
            correlation['benign_votes'] += 1
        
        pulse_count = data.get('pulse_count', 0)
        correlation['pulse_count'] += pulse_count
        
        if data.get('threat_score'):
            correlation['reputation_scores'].append({
                'source': 'alienvault_otx',
                'score': data['threat_score'] * 10  # Normalize to 0-100
            })
        
        if data.get('country_code'):
            correlation['countries'].add(data['country_code'])
        
        # Extract categories from pulses
        pulses = data.get('pulses', [])
        for pulse in pulses:
            tags = pulse.get('tags', [])
            for tag in tags:
                correlation['threat_categories'].add(tag.lower())
    
    def _map_abuseipdb_category(self, category_id: int) -> str:
        """Map AbuseIPDB category IDs to names"""
        category_map = {
            3: 'scanner',
            4: 'dos',
            5: 'bruteforce',
            9: 'malware',
            10: 'botnet',
            14: 'scanner',
            15: 'phishing',
            18: 'bruteforce',
            19: 'botnet',
            20: 'exploit',
            21: 'scanner',
        }
        return category_map.get(category_id, 'suspicious')
    
    def assess_data_quality(self, correlation: Dict) -> Dict[str, Any]:
        """Assess the quality and completeness of correlated data"""
        quality = {
            'completeness': 0.0,
            'source_agreement': 0.0,
            'data_recency': 0.0,
            'overall_quality': 0.0
        }
        
        # Completeness: how many sources provided data
        total_sources = len(correlation['sources_queried'])
        sources_with_data = len(correlation['sources_with_data'])
        quality['completeness'] = (sources_with_data / total_sources * 100) if total_sources > 0 else 0
        
        # Source agreement: do sources agree on maliciousness
        total_votes = correlation['malicious_votes'] + correlation['benign_votes']
        if total_votes > 0:
            agreement = max(correlation['malicious_votes'], correlation['benign_votes'])
            quality['source_agreement'] = (agreement / total_votes) * 100
        
        # Overall quality
        quality['overall_quality'] = (quality['completeness'] + quality['source_agreement']) / 2
        
        return quality


class RiskScoringEngine:
    """Calculate risk scores for indicators"""
    
    def __init__(self):
        self.weights = SCORING_WEIGHTS
        self.category_engine = ThreatCategories()
    
    def calculate_risk_score(self, correlation: Dict) -> Dict[str, Any]:
        """
        Calculate comprehensive risk score
        
        Returns:
            Dictionary with risk_score, severity, confidence, and priority
        """
        scores = {
            'abuse_score': 0.0,
            'malicious_votes_score': 0.0,
            'category_score': 0.0,
            'recency_score': 0.0,
            'total_risk_score': 0.0,
            'severity': 'low',
            'confidence': 0.0,
            'priority': 0,
            'reasoning': []
        }
        
        # 1. Abuse/Reputation Score (40% weight)
        reputation_scores = correlation.get('reputation_scores', [])
        if reputation_scores:
            avg_reputation = sum(s['score'] for s in reputation_scores) / len(reputation_scores)
            scores['abuse_score'] = avg_reputation
            scores['reasoning'].append(f"Average reputation score: {avg_reputation:.1f}")
        
        # 2. Malicious Votes Score (30% weight)
        malicious_votes = correlation.get('malicious_votes', 0)
        benign_votes = correlation.get('benign_votes', 0)
        total_votes = malicious_votes + benign_votes
        
        if total_votes > 0:
            malicious_ratio = malicious_votes / total_votes
            scores['malicious_votes_score'] = malicious_ratio * 100
            scores['reasoning'].append(
                f"Malicious votes: {malicious_votes}/{total_votes} sources"
            )
        
        # 3. Threat Categories Score (20% weight)
        categories = correlation.get('threat_categories', [])
        if categories:
            scores['category_score'] = self.category_engine.calculate_category_score(categories)
            scores['reasoning'].append(
                f"Threat categories: {', '.join(categories[:5])}"
            )
        
        # 4. Recency Score (10% weight)
        # Higher score for recent activity
        total_reports = correlation.get('total_reports', 0)
        pulse_count = correlation.get('pulse_count', 0)
        activity_indicator = total_reports + pulse_count
        
        if activity_indicator > 0:
            # Normalize to 0-100
            scores['recency_score'] = min(100, (activity_indicator / 50) * 100)
            scores['reasoning'].append(
                f"Activity: {total_reports} reports, {pulse_count} pulses"
            )
        
        # Calculate weighted total risk score
        scores['total_risk_score'] = (
            scores['abuse_score'] * self.weights['abuse_score'] +
            scores['malicious_votes_score'] * self.weights['malicious_votes'] +
            scores['category_score'] * self.weights['threat_categories'] +
            scores['recency_score'] * self.weights['recency']
        )
        
        # Determine severity level
        scores['severity'] = self._determine_severity(scores['total_risk_score'])
        
        # Calculate confidence score
        scores['confidence'] = self._calculate_confidence(correlation)
        
        # Calculate priority (0-10)
        scores['priority'] = self._calculate_priority(
            scores['total_risk_score'],
            scores['confidence']
        )
        
        return scores
    
    def _determine_severity(self, risk_score: float) -> str:
        """Determine severity level based on risk score"""
        if risk_score >= SEVERITY_THRESHOLDS['critical']:
            return 'critical'
        elif risk_score >= SEVERITY_THRESHOLDS['high']:
            return 'high'
        elif risk_score >= SEVERITY_THRESHOLDS['medium']:
            return 'medium'
        else:
            return 'low'
    
    def _calculate_confidence(self, correlation: Dict) -> float:
        """
        Calculate confidence in the assessment
        
        Higher confidence when:
        - Multiple sources agree
        - More data points available
        - Recent reports
        """
        confidence_factors = []
        
        # Source agreement
        sources_with_data = len(correlation.get('sources_with_data', []))
        if sources_with_data > 0:
            confidence_factors.append(min(100, sources_with_data * 50))
        
        # Vote agreement
        malicious_votes = correlation.get('malicious_votes', 0)
        benign_votes = correlation.get('benign_votes', 0)
        total_votes = malicious_votes + benign_votes
        
        if total_votes > 0:
            agreement = max(malicious_votes, benign_votes) / total_votes
            confidence_factors.append(agreement * 100)
        
        # Report/pulse count
        total_reports = correlation.get('total_reports', 0)
        pulse_count = correlation.get('pulse_count', 0)
        activity = total_reports + pulse_count
        
        if activity > 0:
            # More reports = higher confidence
            confidence_factors.append(min(100, (activity / 20) * 100))
        
        # Calculate average confidence
        return sum(confidence_factors) / len(confidence_factors) if confidence_factors else 0
    
    def _calculate_priority(self, risk_score: float, confidence: float) -> int:
        """
        Calculate priority level (0-10)
        
        Priority = (risk_score * confidence_weight) / 10
        """
        # Weight confidence slightly (80% risk, 20% confidence)
        weighted_score = (risk_score * 0.8) + (confidence * 0.2)
        return min(10, int(weighted_score / 10))


if __name__ == "__main__":
    # Test correlation and scoring
    logging.basicConfig(level=logging.INFO)
    
    # Sample enrichment data
    sample_enrichment = {
        'indicator': '185.220.101.1',
        'indicator_type': 'ipv4',
        'providers': {
            'abuseipdb': {
                'abuse_confidence_score': 75,
                'total_reports': 25,
                'malicious': True,
                'country_code': 'US',
                'isp': 'Example ISP',
                'reports': [
                    {'categories': [9, 15]},  # malware, phishing
                ]
            },
            'alienvault_otx': {
                'pulse_count': 5,
                'threat_score': 7,
                'malicious': True,
                'country_code': 'US',
                'pulses': [
                    {'tags': ['malware', 'c2']},
                ]
            }
        }
    }
    
    # Test correlation
    correlator = CorrelationEngine()
    correlation = correlator.correlate_enrichments(sample_enrichment)
    
    print("\nCorrelation Results:")
    print(f"  Sources queried: {correlation['sources_queried']}")
    print(f"  Sources with data: {correlation['sources_with_data']}")
    print(f"  Malicious votes: {correlation['malicious_votes']}")
    print(f"  Threat categories: {correlation['threat_categories']}")
    
    # Test scoring
    scorer = RiskScoringEngine()
    scores = scorer.calculate_risk_score(correlation)
    
    print("\nRisk Scoring Results:")
    print(f"  Total Risk Score: {scores['total_risk_score']:.1f}/100")
    print(f"  Severity: {scores['severity'].upper()}")
    print(f"  Confidence: {scores['confidence']:.1f}%")
    print(f"  Priority: {scores['priority']}/10")
    print(f"\n  Reasoning:")
    for reason in scores['reasoning']:
        print(f"    - {reason}")
