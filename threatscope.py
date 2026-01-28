# threatscope.py
# Main ThreatScope CTI pipeline orchestration

import logging
import json
from datetime import datetime
from typing import List, Dict, Any, Optional
from pathlib import Path

from database import Database, Indicator, EnrichmentResult, Alert
from ingestion import CSVIngestion, IndicatorExtractor
from osint_enrichment import EnrichmentEngine
from correlation_scoring import CorrelationEngine, RiskScoringEngine
from config import ALERT_CONFIG, DATABASE_PATH

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class ThreatScopePipeline:
    """Main orchestration pipeline for ThreatScope"""
    
    def __init__(self, db_path: str = str(DATABASE_PATH)):
        """Initialize ThreatScope pipeline"""
        logger.info("Initializing ThreatScope Pipeline")
        
        self.db = Database(db_path)
        self.enrichment_engine = EnrichmentEngine()
        self.correlation_engine = CorrelationEngine()
        self.scoring_engine = RiskScoringEngine()
        self.ingestor = CSVIngestion(self.db)
        
        logger.info("Pipeline initialized successfully")
    
    def ingest_indicators(self, csv_path: str) -> Dict[str, int]:
        """
        Ingest indicators from CSV file
        
        Args:
            csv_path: Path to CSV file
        
        Returns:
            Ingestion statistics
        """
        logger.info(f"Ingesting indicators from: {csv_path}")
        stats = self.ingestor.ingest_csv(csv_path)
        logger.info(f"Ingestion completed: {stats}")
        return stats
    
    def process_indicator(self, indicator: str, indicator_type: str, 
                         source: str = "manual") -> Dict[str, Any]:
        """
        Process a single indicator through the complete pipeline
        
        Steps:
        1. Enrich with OSINT sources
        2. Correlate intelligence
        3. Calculate risk score
        4. Update database
        5. Generate alerts if needed
        
        Args:
            indicator: The indicator value (IP, domain, etc.)
            indicator_type: Type of indicator
            source: Source of the indicator
        
        Returns:
            Complete analysis result
        """
        logger.info(f"Processing indicator: {indicator} ({indicator_type})")
        
        result = {
            'indicator': indicator,
            'indicator_type': indicator_type,
            'status': 'processing',
            'timestamp': datetime.utcnow().isoformat()
        }
        
        try:
            # Step 1: Enrich with OSINT
            logger.info("Step 1: OSINT Enrichment")
            enrichment_data = self.enrichment_engine.enrich_indicator(
                indicator, indicator_type
            )
            result['enrichment'] = enrichment_data
            
            # Step 2: Correlate intelligence
            logger.info("Step 2: Intelligence Correlation")
            correlation = self.correlation_engine.correlate_enrichments(enrichment_data)
            result['correlation'] = correlation
            
            # Step 3: Calculate risk score
            logger.info("Step 3: Risk Scoring")
            scores = self.scoring_engine.calculate_risk_score(correlation)
            result['scores'] = scores
            
            # Step 4: Update database
            logger.info("Step 4: Database Update")
            
            # Create or update indicator
            indicator_obj = Indicator(
                indicator=indicator,
                indicator_type=indicator_type,
                source=source,
                first_seen=datetime.utcnow().isoformat(),
                last_seen=datetime.utcnow().isoformat(),
                risk_score=scores['total_risk_score'],
                severity=scores['severity'],
                confidence=scores['confidence'],
                priority=scores['priority'],
                enrichment_data=json.dumps(correlation),
                status='analyzed'
            )
            
            indicator_id = self.db.insert_indicator(indicator_obj)
            result['indicator_id'] = indicator_id
            
            # Store enrichment results
            for provider_name, provider_data in enrichment_data.get('providers', {}).items():
                if 'error' not in provider_data:
                    enrichment_obj = EnrichmentResult(
                        indicator_id=indicator_id,
                        source=provider_name,
                        reputation_score=provider_data.get('abuse_confidence_score', 
                                                          provider_data.get('threat_score', 0)),
                        threat_categories=json.dumps(
                            correlation.get('threat_categories', [])
                        ),
                        malicious=provider_data.get('malicious', False),
                        abuse_confidence=provider_data.get('abuse_confidence_score', 0),
                        total_reports=provider_data.get('total_reports', 0),
                        country_code=provider_data.get('country_code', ''),
                        isp=provider_data.get('isp', ''),
                        raw_response=json.dumps(provider_data),
                        queried_at=datetime.utcnow().isoformat()
                    )
                    
                    self.db.insert_enrichment(enrichment_obj)
            
            # Step 5: Generate alerts if needed
            logger.info("Step 5: Alert Generation")
            alerts = self._generate_alerts(indicator_id, scores, correlation)
            result['alerts'] = alerts
            
            result['status'] = 'completed'
            logger.info(f"Processing completed for {indicator}")
            
        except Exception as e:
            logger.error(f"Error processing indicator {indicator}: {e}")
            result['status'] = 'error'
            result['error'] = str(e)
        
        return result
    
    def process_batch(self, indicators: List[Dict[str, str]], 
                     source: str = "batch_import") -> List[Dict[str, Any]]:
        """
        Process multiple indicators in batch
        
        Args:
            indicators: List of dicts with 'indicator' and 'indicator_type'
            source: Source identifier
        
        Returns:
            List of processing results
        """
        logger.info(f"Processing batch of {len(indicators)} indicators")
        
        results = []
        for i, ind in enumerate(indicators, 1):
            logger.info(f"Processing {i}/{len(indicators)}: {ind['indicator']}")
            
            result = self.process_indicator(
                ind['indicator'],
                ind['indicator_type'],
                source
            )
            results.append(result)
        
        logger.info(f"Batch processing completed: {len(results)} indicators processed")
        return results
    
    def _generate_alerts(self, indicator_id: int, scores: Dict, 
                        correlation: Dict) -> List[int]:
        """
        Generate alerts based on risk scores and thresholds
        
        Args:
            indicator_id: Database ID of indicator
            scores: Risk scores
            correlation: Correlation data
        
        Returns:
            List of alert IDs
        """
        if not ALERT_CONFIG['enabled']:
            return []
        
        alerts = []
        
        # Critical risk score alert
        if scores['total_risk_score'] >= ALERT_CONFIG['alert_thresholds']['high_risk_score']:
            alert = Alert(
                indicator_id=indicator_id,
                alert_type='high_risk_score',
                severity=scores['severity'],
                title=f"Critical Risk Score: {scores['total_risk_score']:.1f}",
                description=f"Indicator scored {scores['total_risk_score']:.1f}/100 "
                           f"with {scores['confidence']:.1f}% confidence. "
                           f"Threat categories: {', '.join(correlation.get('threat_categories', [])[:3])}",
                triggered_at=datetime.utcnow().isoformat()
            )
            
            alert_id = self.db.insert_alert(alert)
            if alert_id > 0:
                alerts.append(alert_id)
                logger.warning(f"Alert generated: {alert.title}")
        
        # Multiple malicious sources alert
        if correlation.get('malicious_votes', 0) >= 2:
            alert = Alert(
                indicator_id=indicator_id,
                alert_type='multi_source_malicious',
                severity=scores['severity'],
                title="Multiple Sources Report Malicious",
                description=f"{correlation['malicious_votes']} sources report this indicator as malicious",
                triggered_at=datetime.utcnow().isoformat()
            )
            
            alert_id = self.db.insert_alert(alert)
            if alert_id > 0:
                alerts.append(alert_id)
                logger.warning(f"Alert generated: {alert.title}")
        
        return alerts
    
    def get_summary_statistics(self) -> Dict[str, Any]:
        """Get overall system statistics"""
        stats = self.db.get_statistics()
        
        # Add enrichment statistics
        all_indicators = self.db.get_all_indicators()
        
        if all_indicators:
            avg_risk = sum(i['risk_score'] for i in all_indicators) / len(all_indicators)
            stats['avg_risk_score'] = round(avg_risk, 2)
            
            # Count by confidence
            high_conf = sum(1 for i in all_indicators if i['confidence'] >= 75)
            stats['high_confidence_indicators'] = high_conf
        
        return stats
    
    def generate_report(self, output_path: str, format: str = 'json') -> str:
        """
        Generate comprehensive threat intelligence report
        
        Args:
            output_path: Path to save report
            format: Report format (json, csv, html)
        
        Returns:
            Path to generated report
        """
        logger.info(f"Generating {format} report")
        
        # Gather data
        indicators = self.db.get_all_indicators()
        alerts = self.db.get_alerts(acknowledged=False)
        stats = self.get_summary_statistics()
        
        report = {
            'generated_at': datetime.utcnow().isoformat(),
            'summary': stats,
            'indicators': indicators,
            'alerts': alerts,
            'recommendations': self._generate_recommendations(indicators, alerts)
        }
        
        # Save based on format
        if format == 'json':
            with open(output_path, 'w') as f:
                json.dump(report, f, indent=2)
        
        elif format == 'csv':
            import csv
            with open(output_path, 'w', newline='') as f:
                if indicators:
                    writer = csv.DictWriter(f, fieldnames=indicators[0].keys())
                    writer.writeheader()
                    writer.writerows(indicators)
        
        logger.info(f"Report generated: {output_path}")
        return output_path
    
    def _generate_recommendations(self, indicators: List[Dict], 
                                  alerts: List[Dict]) -> List[str]:
        """Generate actionable recommendations"""
        recommendations = []
        
        # Count critical indicators
        critical = [i for i in indicators if i['severity'] == 'critical']
        high = [i for i in indicators if i['severity'] == 'high']
        
        if critical:
            recommendations.append(
                f"URGENT: {len(critical)} critical indicators require immediate investigation"
            )
        
        if high:
            recommendations.append(
                f"HIGH: {len(high)} high-severity indicators should be reviewed"
            )
        
        if len(alerts) > 10:
            recommendations.append(
                f"Review and acknowledge {len(alerts)} pending alerts"
            )
        
        # Analyze threat categories
        all_categories = []
        for ind in indicators:
            try:
                enrichment = json.loads(ind.get('enrichment_data', '{}'))
                all_categories.extend(enrichment.get('threat_categories', []))
            except:
                pass
        
        if all_categories:
            from collections import Counter
            top_categories = Counter(all_categories).most_common(3)
            recommendations.append(
                f"Top threat categories: {', '.join(cat for cat, _ in top_categories)}"
            )
        
        return recommendations
    
    def close(self):
        """Close database connections"""
        self.db.close()
        logger.info("Pipeline closed")


def main():
    """Main entry point for ThreatScope"""
    logger.info("="*60)
    logger.info("ThreatScope - Cyber Threat Intelligence Platform")
    logger.info("="*60)
    
    # Initialize pipeline
    pipeline = ThreatScopePipeline()
    
    # Example: Process sample indicators
    sample_indicators = [
        {'indicator': '8.8.8.8', 'indicator_type': 'ipv4'},
        {'indicator': 'google.com', 'indicator_type': 'domain'},
    ]
    
    print("\nProcessing sample indicators...")
    results = pipeline.process_batch(sample_indicators, source='demo')
    
    print("\n" + "="*60)
    print("PROCESSING RESULTS")
    print("="*60)
    
    for result in results:
        print(f"\nIndicator: {result['indicator']}")
        print(f"Status: {result['status']}")
        
        if result['status'] == 'completed':
            scores = result.get('scores', {})
            print(f"Risk Score: {scores.get('total_risk_score', 0):.1f}/100")
            print(f"Severity: {scores.get('severity', 'unknown').upper()}")
            print(f"Confidence: {scores.get('confidence', 0):.1f}%")
            print(f"Priority: {scores.get('priority', 0)}/10")
    
    # Get statistics
    print("\n" + "="*60)
    print("SYSTEM STATISTICS")
    print("="*60)
    
    stats = pipeline.get_summary_statistics()
    for key, value in stats.items():
        print(f"{key}: {value}")
    
    # Close pipeline
    pipeline.close()


if __name__ == "__main__":
    main()
