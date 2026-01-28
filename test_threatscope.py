# test_threatscope.py
# Basic test suite for ThreatScope components

import pytest
import os
from datetime import datetime
from database import Database, Indicator, EnrichmentResult
from ingestion import IndicatorExtractor, CSVIngestion
from correlation_scoring import CorrelationEngine, RiskScoringEngine

# Test Database Path
TEST_DB_PATH = "data/test_threatscope.db"


class TestDatabase:
    """Test database operations"""
    
    @pytest.fixture
    def db(self):
        """Create test database"""
        # Remove existing test database
        if os.path.exists(TEST_DB_PATH):
            os.remove(TEST_DB_PATH)
        
        db = Database(TEST_DB_PATH)
        yield db
        db.close()
        
        # Cleanup
        if os.path.exists(TEST_DB_PATH):
            os.remove(TEST_DB_PATH)
    
    def test_database_initialization(self, db):
        """Test database is created with proper schema"""
        stats = db.get_statistics()
        assert stats is not None
        assert stats['total_indicators'] == 0
    
    def test_insert_indicator(self, db):
        """Test inserting an indicator"""
        indicator = Indicator(
            indicator="8.8.8.8",
            indicator_type="ipv4",
            source="test",
            first_seen=datetime.utcnow().isoformat(),
            last_seen=datetime.utcnow().isoformat(),
            status="new"
        )
        
        indicator_id = db.insert_indicator(indicator)
        assert indicator_id > 0
        
        # Verify insertion
        retrieved = db.get_indicator(indicator_id)
        assert retrieved is not None
        assert retrieved['indicator'] == "8.8.8.8"
    
    def test_insert_duplicate_indicator(self, db):
        """Test updating existing indicator"""
        indicator = Indicator(
            indicator="1.1.1.1",
            indicator_type="ipv4",
            source="test",
            first_seen=datetime.utcnow().isoformat(),
            last_seen=datetime.utcnow().isoformat(),
            risk_score=50,
            status="new"
        )
        
        # Insert first time
        id1 = db.insert_indicator(indicator)
        
        # Update with higher risk score
        indicator.risk_score = 75
        id2 = db.insert_indicator(indicator)
        
        # Should get same ID (update, not insert)
        assert id1 == id2
        
        # Verify update
        retrieved = db.get_indicator(id1)
        assert retrieved['risk_score'] == 75
    
    def test_get_statistics(self, db):
        """Test statistics retrieval"""
        # Insert test indicators
        for i, severity in enumerate(['low', 'medium', 'high', 'critical']):
            indicator = Indicator(
                indicator=f"192.168.1.{i}",
                indicator_type="ipv4",
                source="test",
                severity=severity,
                first_seen=datetime.utcnow().isoformat(),
                last_seen=datetime.utcnow().isoformat(),
                status="new"
            )
            db.insert_indicator(indicator)
        
        stats = db.get_statistics()
        assert stats['total_indicators'] == 4
        assert stats['critical_severity'] == 1
        assert stats['high_severity'] == 1


class TestIndicatorExtractor:
    """Test indicator extraction"""
    
    def test_extract_ipv4(self):
        """Test IPv4 extraction"""
        text = "Connection from 192.168.1.100 to 8.8.8.8"
        extractor = IndicatorExtractor()
        
        ips = extractor.extract_ipv4(text, exclude_private=False)
        assert len(ips) == 2
        assert "192.168.1.100" in ips
        assert "8.8.8.8" in ips
    
    def test_exclude_private_ips(self):
        """Test private IP filtering"""
        text = "Private: 192.168.1.1, Public: 8.8.8.8"
        extractor = IndicatorExtractor()
        
        ips = extractor.extract_ipv4(text, exclude_private=True)
        assert len(ips) == 1
        assert "8.8.8.8" in ips
        assert "192.168.1.1" not in ips
    
    def test_extract_domains(self):
        """Test domain extraction"""
        text = "Visit malicious-domain.com or google.com"
        extractor = IndicatorExtractor()
        
        domains = extractor.extract_domains(text)
        assert len(domains) >= 2
        assert "malicious-domain.com" in domains or "google.com" in domains
    
    def test_extract_urls(self):
        """Test URL extraction"""
        text = "Download from http://example.com/malware.exe"
        extractor = IndicatorExtractor()
        
        urls = extractor.extract_urls(text)
        assert len(urls) == 1
        assert "http://example.com/malware.exe" in urls
    
    def test_identify_indicator_type(self):
        """Test indicator type identification"""
        extractor = IndicatorExtractor()
        
        assert extractor.identify_indicator_type("8.8.8.8") == "ipv4"
        assert extractor.identify_indicator_type("example.com") == "domain"
        assert extractor.identify_indicator_type("http://example.com") == "url"
        assert extractor.identify_indicator_type("5d41402abc4b2a76b9719d911017c592") == "hash_md5"


class TestCorrelationEngine:
    """Test correlation logic"""
    
    def test_correlate_single_source(self):
        """Test correlation with single source"""
        engine = CorrelationEngine()
        
        enrichment_data = {
            'indicator': '8.8.8.8',
            'indicator_type': 'ipv4',
            'providers': {
                'abuseipdb': {
                    'abuse_confidence_score': 0,
                    'total_reports': 0,
                    'malicious': False,
                    'country_code': 'US'
                }
            }
        }
        
        correlation = engine.correlate_enrichments(enrichment_data)
        
        assert correlation['indicator'] == '8.8.8.8'
        assert len(correlation['sources_queried']) == 1
        assert len(correlation['sources_with_data']) == 1
        assert correlation['benign_votes'] == 1
        assert correlation['malicious_votes'] == 0
    
    def test_correlate_multi_source_agreement(self):
        """Test correlation with multiple sources agreeing"""
        engine = CorrelationEngine()
        
        enrichment_data = {
            'indicator': '1.2.3.4',
            'indicator_type': 'ipv4',
            'providers': {
                'abuseipdb': {
                    'abuse_confidence_score': 75,
                    'malicious': True,
                    'total_reports': 50
                },
                'alienvault_otx': {
                    'pulse_count': 10,
                    'malicious': True,
                    'threat_score': 8
                }
            }
        }
        
        correlation = engine.correlate_enrichments(enrichment_data)
        
        assert correlation['malicious_votes'] == 2
        assert correlation['benign_votes'] == 0
        assert len(correlation['sources_with_data']) == 2


class TestRiskScoringEngine:
    """Test risk scoring"""
    
    def test_scoring_benign_indicator(self):
        """Test scoring of benign indicator"""
        engine = RiskScoringEngine()
        
        correlation = {
            'malicious_votes': 0,
            'benign_votes': 2,
            'reputation_scores': [{'score': 0}, {'score': 5}],
            'threat_categories': [],
            'total_reports': 0,
            'pulse_count': 0
        }
        
        scores = engine.calculate_risk_score(correlation)
        
        assert scores['total_risk_score'] < 30
        assert scores['severity'] == 'low'
    
    def test_scoring_malicious_indicator(self):
        """Test scoring of malicious indicator"""
        engine = RiskScoringEngine()
        
        correlation = {
            'malicious_votes': 2,
            'benign_votes': 0,
            'reputation_scores': [
                {'source': 'abuseipdb', 'score': 85},
                {'source': 'otx', 'score': 75}
            ],
            'threat_categories': ['malware', 'c2', 'botnet'],
            'total_reports': 100,
            'pulse_count': 15
        }
        
        scores = engine.calculate_risk_score(correlation)
        
        assert scores['total_risk_score'] >= 70
        assert scores['severity'] in ['high', 'critical']
        assert scores['confidence'] > 50
    
    def test_severity_classification(self):
        """Test severity level determination"""
        engine = RiskScoringEngine()
        
        assert engine._determine_severity(85) == 'critical'
        assert engine._determine_severity(70) == 'high'
        assert engine._determine_severity(50) == 'medium'
        assert engine._determine_severity(30) == 'low'


class TestCSVIngestion:
    """Test CSV ingestion"""
    
    @pytest.fixture
    def db(self):
        """Create test database"""
        if os.path.exists(TEST_DB_PATH):
            os.remove(TEST_DB_PATH)
        db = Database(TEST_DB_PATH)
        yield db
        db.close()
        if os.path.exists(TEST_DB_PATH):
            os.remove(TEST_DB_PATH)
    
    def test_csv_ingestion(self, db, tmp_path):
        """Test CSV file ingestion"""
        # Create temporary CSV
        csv_content = """indicator,type,source,timestamp
8.8.8.8,ipv4,test,2025-01-27T10:00:00Z
google.com,domain,test,2025-01-27T11:00:00Z
"""
        csv_file = tmp_path / "test_indicators.csv"
        csv_file.write_text(csv_content)
        
        # Ingest
        ingestor = CSVIngestion(db)
        stats = ingestor.ingest_csv(str(csv_file))
        
        assert stats['total_rows'] == 2
        assert stats['indicators_added'] >= 2
        assert stats['errors'] == 0


# Integration Tests
class TestIntegration:
    """Integration tests"""
    
    def test_end_to_end_benign(self):
        """Test complete pipeline with benign indicator"""
        # This test would require API keys, so we'll mock it
        # In a real scenario, you'd use pytest-mock or responses library
        pass
    
    def test_end_to_end_malicious(self):
        """Test complete pipeline with malicious indicator"""
        # Similar to above, would need API mocking
        pass


# Run tests
if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
