"""
OSINT CTI Platform - Comprehensive Testing Suite
Tests all components with known good and malicious indicators
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from ingestion import IndicatorIngestion
from enrichment import OSINTEnrichment
from correlation import IntelligenceCorrelation
from scoring import ThreatScoring
from storage import CTIStorage
from pipeline import CTIPipeline

import json


class CTITester:
    """Comprehensive testing for CTI platform"""
    
    def __init__(self):
        self.test_results = {
            'passed': 0,
            'failed': 0,
            'tests': []
        }
        
        # Known test indicators
        self.benign_indicators = [
            "8.8.8.8",  # Google DNS
            "1.1.1.1",  # Cloudflare DNS
            "google.com",
            "github.com"
        ]
        
        self.suspicious_indicators = [
            "192.0.2.1",  # TEST-NET (should be clean but used for testing)
            "example.com"  # Reserved domain
        ]
        
        # Note: We won't use actual malicious IPs/domains in testing
        # In production, you would use known IOCs from threat feeds
    
    def run_test(self, test_name, test_func):
        """Run a single test"""
        print(f"\n{'='*60}")
        print(f"TEST: {test_name}")
        print('='*60)
        
        try:
            test_func()
            print(f"✅ PASSED: {test_name}")
            self.test_results['passed'] += 1
            self.test_results['tests'].append({
                'name': test_name,
                'status': 'PASSED'
            })
        except Exception as e:
            print(f"❌ FAILED: {test_name}")
            print(f"Error: {str(e)}")
            self.test_results['failed'] += 1
            self.test_results['tests'].append({
                'name': test_name,
                'status': 'FAILED',
                'error': str(e)
            })
    
    def test_ingestion(self):
        """Test indicator ingestion"""
        ingestion = IndicatorIngestion()
        
        # Test valid indicators
        test_indicators = self.benign_indicators + self.suspicious_indicators
        stats = ingestion.ingest_from_list(test_indicators)
        
        print(f"Ingestion stats: {stats}")
        
        assert stats['valid'] > 0, "Should have valid indicators"
        assert stats['total_read'] == len(test_indicators), "Should read all indicators"
        
        valid = ingestion.get_valid_indicators()
        print(f"Valid indicators: {len(valid)}")
        
        for ind in valid[:3]:
            print(f"  - {ind['indicator']} ({ind['type']})")
    
    def test_enrichment_structure(self):
        """Test enrichment without API calls"""
        enrichment = OSINTEnrichment()
        
        # Test with minimal enrichment (no API keys)
        result = enrichment.enrich_indicator("8.8.8.8", "ip", sources=[])
        
        print(f"Enrichment result structure: {json.dumps(result, indent=2)}")
        
        assert 'indicator' in result, "Should have indicator field"
        assert 'type' in result, "Should have type field"
        assert 'sources' in result, "Should have sources field"
    
    def test_correlation(self):
        """Test intelligence correlation"""
        correlator = IntelligenceCorrelation()
        
        # Mock enrichment data
        mock_enrichment = {
            'indicator': '8.8.8.8',
            'type': 'ip',
            'sources': [
                {
                    'source': 'abuseipdb',
                    'success': True,
                    'data': {
                        'abuse_confidence_score': 0,
                        'total_reports': 0,
                        'country_code': 'US',
                        'isp': 'Google LLC',
                        'is_whitelisted': True
                    }
                },
                {
                    'source': 'alienvault_otx',
                    'success': True,
                    'data': {
                        'pulse_count': 0,
                        'country_code': 'US'
                    }
                }
            ]
        }
        
        result = correlator.correlate_enrichment(mock_enrichment)
        
        print(f"Correlation result: {json.dumps(result, indent=2)}")
        
        assert 'summary' in result, "Should have summary"
        assert 'confidence_indicators' in result, "Should have confidence indicators"
        assert result['summary']['is_malicious'] == False, "Google DNS should not be malicious"
    
    def test_scoring(self):
        """Test threat scoring"""
        scorer = ThreatScoring()
        
        # Mock correlation for benign indicator
        mock_correlation_benign = {
            'indicator': '8.8.8.8',
            'type': 'ip',
            'sources_checked': 2,
            'sources_with_data': 2,
            'threat_signals': [],
            'reputation_scores': [],
            'malware_families': [],
            'threat_categories': [],
            'confidence_indicators': {
                'source_agreement': 0.5,
                'data_completeness': 0.7
            }
        }
        
        result = scorer.calculate_comprehensive_score(mock_correlation_benign)
        
        print(f"Scoring result: {json.dumps(result, indent=2)}")
        
        assert 'risk_score' in result, "Should have risk score"
        assert 'priority_score' in result, "Should have priority score"
        assert result['risk_level'] == 'clean', "Benign indicator should be clean"
        
        # Mock correlation for malicious indicator
        mock_correlation_malicious = {
            'indicator': '192.0.2.1',
            'type': 'ip',
            'sources_checked': 3,
            'sources_with_data': 3,
            'threat_signals': [
                {'source': 'abuseipdb', 'signal': 'abuse_reports', 'value': 85},
                {'source': 'threatfox', 'signal': 'malicious_iocs', 'value': 10}
            ],
            'reputation_scores': [
                {'source': 'abuseipdb', 'score': 85}
            ],
            'malware_families': ['emotet', 'trickbot'],
            'threat_categories': ['malware', 'c2'],
            'confidence_indicators': {
                'source_agreement': 1.0,
                'data_completeness': 0.9
            }
        }
        
        result_mal = scorer.calculate_comprehensive_score(mock_correlation_malicious)
        
        print(f"\nMalicious scoring: {json.dumps(result_mal, indent=2)}")
        
        assert result_mal['risk_level'] in ['high', 'critical'], "Malicious should be high/critical"
        assert result_mal['recommended_action'] != 'whitelist_candidate', "Should not recommend whitelist"
    
    def test_storage(self):
        """Test storage operations"""
        storage = CTIStorage(':memory:')
        
        # Store test indicator
        indicator = {
            'id': 'test_001',
            'indicator': '8.8.8.8',
            'type': 'ip',
            'first_seen': '2024-01-01T00:00:00',
            'source': 'test'
        }
        
        result = storage.store_indicator(indicator)
        assert result == True, "Should store successfully"
        
        # Retrieve indicator
        profile = storage.get_indicator_full_profile('8.8.8.8')
        
        print(f"Retrieved profile: {profile}")
        
        assert profile is not None, "Should retrieve indicator"
        assert profile['indicator'] == '8.8.8.8', "Should match indicator"
        
        # Get statistics
        stats = storage.get_statistics()
        print(f"Storage stats: {stats}")
        
        assert stats['total_indicators'] > 0, "Should have indicators"
        
        storage.close()
    
    def test_pipeline_integration(self):
        """Test complete pipeline"""
        pipeline = CTIPipeline(db_path=':memory:')
        
        # Process benign indicators
        results = pipeline.process_indicators(
            self.benign_indicators[:2],
            skip_enrichment=True  # Skip for speed
        )
        
        print(f"Pipeline results: {json.dumps(results['statistics'], indent=2)}")
        
        assert results['statistics']['pipeline']['indicators_processed'] == 2, "Should process 2 indicators"
        assert len(results['indicators']) == 2, "Should return 2 results"
        
        # Check scoring
        for result in results['indicators']:
            print(f"\nIndicator: {result['indicator']['indicator']}")
            print(f"  Risk: {result['scoring']['risk_level']}")
            print(f"  Action: {result['scoring']['recommended_action']}")
        
        pipeline.close()
    
    def test_csv_ingestion(self):
        """Test CSV file ingestion"""
        csv_path = os.path.join(os.path.dirname(__file__), '..', 'data', 'sample_indicators.csv')
        
        if not os.path.exists(csv_path):
            print(f"Skipping: CSV file not found at {csv_path}")
            return
        
        ingestion = IndicatorIngestion()
        stats = ingestion.ingest_from_csv(csv_path, 'indicator', 'type')
        
        print(f"CSV ingestion stats: {stats}")
        
        assert stats['valid'] > 0, "Should have valid indicators from CSV"
        
        valid = ingestion.get_valid_indicators()
        print(f"Loaded {len(valid)} indicators from CSV:")
        for ind in valid[:5]:
            print(f"  - {ind['indicator']} ({ind['type']})")
    
    def run_all_tests(self):
        """Run all tests"""
        print("\n" + "="*60)
        print("OSINT CTI PLATFORM - COMPREHENSIVE TEST SUITE")
        print("="*60)
        
        self.run_test("Indicator Ingestion", self.test_ingestion)
        self.run_test("Enrichment Structure", self.test_enrichment_structure)
        self.run_test("Intelligence Correlation", self.test_correlation)
        self.run_test("Threat Scoring", self.test_scoring)
        self.run_test("Storage Operations", self.test_storage)
        self.run_test("Pipeline Integration", self.test_pipeline_integration)
        self.run_test("CSV File Ingestion", self.test_csv_ingestion)
        
        # Summary
        print("\n" + "="*60)
        print("TEST SUMMARY")
        print("="*60)
        print(f"✅ Passed: {self.test_results['passed']}")
        print(f"❌ Failed: {self.test_results['failed']}")
        print(f"Total: {self.test_results['passed'] + self.test_results['failed']}")
        
        if self.test_results['failed'] > 0:
            print("\nFailed tests:")
            for test in self.test_results['tests']:
                if test['status'] == 'FAILED':
                    print(f"  - {test['name']}: {test.get('error', 'Unknown error')}")
        
        return self.test_results['failed'] == 0


if __name__ == "__main__":
    tester = CTITester()
    success = tester.run_all_tests()
    
    if success:
        print("\n🎉 All tests passed!")
        exit(0)
    else:
        print("\n⚠️  Some tests failed!")
        exit(1)
