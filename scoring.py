"""
OSINT CTI Platform - Scoring & Prioritization Module
Calculates risk, severity, confidence, and priority scores for indicators
"""

from typing import Dict, List
from datetime import datetime
import math


class ThreatScoring:
    """
    Calculates multi-dimensional threat scores for indicators
    """
    
    def __init__(self):
        # Scoring weights
        self.weights = {
            'abuse_confidence': 0.35,
            'threat_signals': 0.25,
            'malware_association': 0.20,
            'source_consensus': 0.15,
            'recency': 0.05
        }
        
        # Severity thresholds
        self.severity_thresholds = {
            'critical': 90,
            'high': 70,
            'medium': 50,
            'low': 30,
            'informational': 0
        }
        
        # Risk level mapping
        self.risk_levels = ['clean', 'low', 'medium', 'high', 'critical']
    
    def calculate_comprehensive_score(self, correlation: Dict) -> Dict:
        """
        Calculate comprehensive threat scores
        
        Args:
            correlation: Correlated intelligence data
            
        Returns:
            Dictionary with multiple scoring dimensions
        """
        scores = {
            'indicator': correlation.get('indicator'),
            'type': correlation.get('type'),
            'scoring_timestamp': datetime.utcnow().isoformat(),
            'risk_score': 0.0,
            'severity_score': 0.0,
            'confidence_score': 0.0,
            'priority_score': 0.0,
            'risk_level': 'clean',
            'severity_level': 'informational',
            'confidence_level': 'low',
            'priority_level': 'low',
            'score_breakdown': {},
            'recommended_action': 'monitor'
        }
        
        # Calculate individual components
        abuse_score = self._calculate_abuse_score(correlation)
        threat_signal_score = self._calculate_threat_signal_score(correlation)
        malware_score = self._calculate_malware_score(correlation)
        consensus_score = self._calculate_consensus_score(correlation)
        recency_score = self._calculate_recency_score(correlation)
        
        # Store breakdown
        scores['score_breakdown'] = {
            'abuse_confidence': abuse_score,
            'threat_signals': threat_signal_score,
            'malware_association': malware_score,
            'source_consensus': consensus_score,
            'recency': recency_score
        }
        
        # Calculate weighted risk score (0-100)
        scores['risk_score'] = (
            abuse_score * self.weights['abuse_confidence'] +
            threat_signal_score * self.weights['threat_signals'] +
            malware_score * self.weights['malware_association'] +
            consensus_score * self.weights['source_consensus'] +
            recency_score * self.weights['recency']
        )
        
        # Calculate severity score
        scores['severity_score'] = self._calculate_severity(correlation, scores['risk_score'])
        
        # Calculate confidence score
        scores['confidence_score'] = self._calculate_confidence_score(correlation)
        
        # Calculate priority score
        scores['priority_score'] = self._calculate_priority(
            scores['risk_score'],
            scores['severity_score'],
            scores['confidence_score']
        )
        
        # Assign levels
        scores['risk_level'] = self._get_risk_level(scores['risk_score'])
        scores['severity_level'] = self._get_severity_level(scores['severity_score'])
        scores['confidence_level'] = self._get_confidence_level(scores['confidence_score'])
        scores['priority_level'] = self._get_priority_level(scores['priority_score'])
        
        # Recommended action
        scores['recommended_action'] = self._recommend_action(scores)
        
        return scores
    
    def _calculate_abuse_score(self, correlation: Dict) -> float:
        """Calculate score based on abuse reports"""
        reputation_scores = correlation.get('reputation_scores', [])
        
        if not reputation_scores:
            return 0.0
        
        # Prioritize AbuseIPDB scores
        abuse_scores = [r['score'] for r in reputation_scores 
                       if r['source'] == 'abuseipdb']
        
        if abuse_scores:
            return max(abuse_scores)
        
        # Use other reputation scores (normalize if needed)
        return min(max(reputation_scores, key=lambda x: x.get('score', 0)).get('score', 0), 100)
    
    def _calculate_threat_signal_score(self, correlation: Dict) -> float:
        """Calculate score based on threat signals"""
        signals = correlation.get('threat_signals', [])
        
        if not signals:
            return 0.0
        
        # Score based on number and severity of signals
        base_score = min(len(signals) * 15, 100)
        
        # Boost for specific high-severity signals
        high_severity_signals = ['malicious_iocs', 'malicious_urls', 'tor_exit_node']
        
        for signal in signals:
            if signal.get('signal') in high_severity_signals:
                base_score = min(base_score + 10, 100)
        
        return base_score
    
    def _calculate_malware_score(self, correlation: Dict) -> float:
        """Calculate score based on malware associations"""
        malware_families = correlation.get('malware_families', [])
        threat_categories = correlation.get('threat_categories', [])
        
        if not malware_families and not threat_categories:
            return 0.0
        
        # Base score for any malware association
        score = 50.0
        
        # Increase for multiple families
        score += min(len(set(malware_families)) * 10, 30)
        
        # Increase for high-risk categories
        high_risk_categories = ['ransomware', 'c2', 'exploit']
        for category in threat_categories:
            if category in high_risk_categories:
                score = min(score + 15, 100)
        
        return min(score, 100)
    
    def _calculate_consensus_score(self, correlation: Dict) -> float:
        """Calculate score based on source consensus"""
        sources_checked = correlation.get('sources_checked', 0)
        sources_with_data = correlation.get('sources_with_data', 0)
        
        if sources_checked == 0:
            return 0.0
        
        # Percentage of sources that found threats
        signals = correlation.get('threat_signals', [])
        unique_sources_with_threats = len(set(s['source'] for s in signals))
        
        if sources_checked > 0:
            consensus_ratio = unique_sources_with_threats / sources_checked
            return consensus_ratio * 100
        
        return 0.0
    
    def _calculate_recency_score(self, correlation: Dict) -> float:
        """Calculate score based on recency of threat data"""
        # For now, return a default moderate score
        # In production, this would analyze timestamps from threat feeds
        return 50.0
    
    def _calculate_severity(self, correlation: Dict, risk_score: float) -> float:
        """Calculate severity score"""
        severity = risk_score
        
        # Increase severity for specific threat types
        threat_categories = correlation.get('threat_categories', [])
        
        critical_threats = ['ransomware', 'c2', 'exploit']
        for threat in critical_threats:
            if threat in threat_categories:
                severity = min(severity + 10, 100)
        
        return severity
    
    def _calculate_confidence_score(self, correlation: Dict) -> float:
        """Calculate confidence in the assessment"""
        confidence_indicators = correlation.get('confidence_indicators', {})
        
        source_agreement = confidence_indicators.get('source_agreement', 0.0)
        data_completeness = confidence_indicators.get('data_completeness', 0.0)
        
        # Weighted average
        confidence = (source_agreement * 0.6 + data_completeness * 0.4) * 100
        
        return confidence
    
    def _calculate_priority(self, risk: float, severity: float, confidence: float) -> float:
        """
        Calculate priority score using multi-factor formula
        
        Priority = (Risk * 0.4) + (Severity * 0.3) + (Confidence * 0.3)
        """
        priority = (risk * 0.4) + (severity * 0.3) + (confidence * 0.3)
        return priority
    
    def _get_risk_level(self, score: float) -> str:
        """Convert risk score to level"""
        if score >= 80:
            return 'critical'
        elif score >= 60:
            return 'high'
        elif score >= 40:
            return 'medium'
        elif score >= 20:
            return 'low'
        else:
            return 'clean'
    
    def _get_severity_level(self, score: float) -> str:
        """Convert severity score to level"""
        for level, threshold in sorted(self.severity_thresholds.items(), 
                                      key=lambda x: x[1], reverse=True):
            if score >= threshold:
                return level
        return 'informational'
    
    def _get_confidence_level(self, score: float) -> str:
        """Convert confidence score to level"""
        if score >= 75:
            return 'high'
        elif score >= 50:
            return 'medium'
        elif score >= 25:
            return 'low'
        else:
            return 'very low'
    
    def _get_priority_level(self, score: float) -> str:
        """Convert priority score to level"""
        if score >= 80:
            return 'critical'
        elif score >= 65:
            return 'high'
        elif score >= 45:
            return 'medium'
        elif score >= 25:
            return 'low'
        else:
            return 'informational'
    
    def _recommend_action(self, scores: Dict) -> str:
        """Recommend analyst action based on scores"""
        risk_level = scores['risk_level']
        confidence_level = scores['confidence_level']
        
        if risk_level == 'critical':
            if confidence_level in ['high', 'medium']:
                return 'block_recommended'
            else:
                return 'investigate_urgently'
        
        elif risk_level == 'high':
            if confidence_level == 'high':
                return 'investigate_and_consider_blocking'
            else:
                return 'investigate'
        
        elif risk_level == 'medium':
            return 'investigate'
        
        elif risk_level == 'low':
            return 'monitor'
        
        else:
            return 'whitelist_candidate'
    
    def batch_score(self, correlations: List[Dict]) -> List[Dict]:
        """
        Score multiple indicators and return sorted by priority
        
        Args:
            correlations: List of correlation results
            
        Returns:
            List of scored indicators, sorted by priority
        """
        scored = []
        
        for correlation in correlations:
            score = self.calculate_comprehensive_score(correlation)
            scored.append(score)
        
        # Sort by priority score (descending)
        scored.sort(key=lambda x: x['priority_score'], reverse=True)
        
        return scored


# Example usage
if __name__ == "__main__":
    # Mock correlation data
    mock_correlation = {
        'indicator': '192.0.2.1',
        'type': 'ip',
        'sources_checked': 3,
        'sources_with_data': 2,
        'threat_signals': [
            {'source': 'abuseipdb', 'signal': 'abuse_reports', 'value': 80},
            {'source': 'threatfox', 'signal': 'malicious_iocs', 'value': 5}
        ],
        'reputation_scores': [
            {'source': 'abuseipdb', 'score': 80}
        ],
        'malware_families': ['emotet', 'trickbot'],
        'threat_categories': ['malware', 'c2'],
        'confidence_indicators': {
            'source_agreement': 0.67,
            'data_completeness': 0.8,
            'overall_confidence': 'medium'
        }
    }
    
    scorer = ThreatScoring()
    result = scorer.calculate_comprehensive_score(mock_correlation)
    
    import json
    print(json.dumps(result, indent=2))
