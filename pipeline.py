"""
OSINT CTI Platform - Main Pipeline Orchestrator
Coordinates the complete CTI workflow from ingestion to scoring
"""

from typing import List, Dict, Optional
import time
from datetime import datetime

from ingestion import IndicatorIngestion
from enrichment import OSINTEnrichment
from correlation import IntelligenceCorrelation
from scoring import ThreatScoring
from storage import CTIStorage


class CTIPipeline:
    """
    Main orchestration pipeline for the CTI platform
    """
    
    def __init__(self, config: Dict = None, db_path: str = 'cti_platform.db'):
        """
        Initialize CTI pipeline
        
        Args:
            config: Configuration dictionary (API keys, settings)
            db_path: Path to SQLite database
        """
        self.config = config or {}
        
        # Initialize components
        self.ingestion = IndicatorIngestion()
        self.enrichment = OSINTEnrichment(config)
        self.correlation = IntelligenceCorrelation()
        self.scoring = ThreatScoring()
        self.storage = CTIStorage(db_path)
        
        self.pipeline_stats = {
            'start_time': None,
            'end_time': None,
            'duration': None,
            'indicators_processed': 0,
            'indicators_enriched': 0,
            'indicators_scored': 0,
            'errors': []
        }
    
    def process_indicators(self, indicators: List[str], 
                          sources: List[str] = None,
                          skip_enrichment: bool = False) -> Dict:
        """
        Process a list of indicators through the complete pipeline
        
        Args:
            indicators: List of indicator strings (IPs or domains)
            sources: OSINT sources to use (None = all available)
            skip_enrichment: Skip enrichment (use for testing)
            
        Returns:
            Dictionary with pipeline results and statistics
        """
        self.pipeline_stats['start_time'] = datetime.utcnow().isoformat()
        start_time = time.time()
        
        results = {
            'indicators': [],
            'statistics': {},
            'errors': []
        }
        
        # Step 1: Ingestion
        print(f"[Pipeline] Step 1: Ingesting {len(indicators)} indicators...")
        ingestion_stats = self.ingestion.ingest_from_list(indicators)
        print(f"[Pipeline] Ingestion complete: {ingestion_stats}")
        
        valid_indicators = self.ingestion.get_valid_indicators()
        self.pipeline_stats['indicators_processed'] = len(valid_indicators)
        
        # Step 2: Process each indicator
        for idx, indicator_data in enumerate(valid_indicators, 1):
            print(f"\n[Pipeline] Processing {idx}/{len(valid_indicators)}: {indicator_data['indicator']}")
            
            try:
                # Store indicator
                self.storage.store_indicator(indicator_data)
                
                indicator = indicator_data['indicator']
                indicator_type = indicator_data['type']
                indicator_id = indicator_data['id']
                
                # Step 3: Enrichment
                if not skip_enrichment:
                    print(f"  -> Enriching via OSINT sources...")
                    enrichment_data = self.enrichment.enrich_indicator(
                        indicator, 
                        indicator_type,
                        sources=sources
                    )
                    
                    # Store enrichment
                    self.storage.store_enrichment(indicator_id, enrichment_data)
                    self.pipeline_stats['indicators_enriched'] += 1
                else:
                    # Create minimal enrichment data for testing
                    enrichment_data = {
                        'indicator': indicator,
                        'type': indicator_type,
                        'sources': []
                    }
                
                # Step 4: Correlation
                print(f"  -> Correlating intelligence...")
                correlation_data = self.correlation.correlate_enrichment(enrichment_data)
                
                # Store correlation
                self.storage.store_correlation(indicator_id, correlation_data)
                
                # Step 5: Scoring
                print(f"  -> Calculating threat scores...")
                scoring_data = self.scoring.calculate_comprehensive_score(correlation_data)
                
                # Store scoring
                self.storage.store_scoring(indicator_id, scoring_data)
                self.pipeline_stats['indicators_scored'] += 1
                
                # Compile result
                result = {
                    'indicator': indicator_data,
                    'enrichment': enrichment_data,
                    'correlation': correlation_data,
                    'scoring': scoring_data
                }
                
                results['indicators'].append(result)
                
                print(f"  -> Risk: {scoring_data['risk_level']} | "
                      f"Priority: {scoring_data['priority_level']} | "
                      f"Action: {scoring_data['recommended_action']}")
            
            except Exception as e:
                error_msg = f"Error processing {indicator_data['indicator']}: {str(e)}"
                print(f"  -> ERROR: {error_msg}")
                self.pipeline_stats['errors'].append(error_msg)
                results['errors'].append(error_msg)
        
        # Calculate statistics
        self.pipeline_stats['end_time'] = datetime.utcnow().isoformat()
        self.pipeline_stats['duration'] = time.time() - start_time
        
        results['statistics'] = {
            'ingestion': ingestion_stats,
            'pipeline': self.pipeline_stats,
            'storage': self.storage.get_statistics()
        }
        
        print(f"\n[Pipeline] Complete! Processed {self.pipeline_stats['indicators_processed']} "
              f"indicators in {self.pipeline_stats['duration']:.2f} seconds")
        
        return results
    
    def process_csv(self, csv_path: str, indicator_column: str = 'indicator',
                   type_column: str = None, sources: List[str] = None) -> Dict:
        """
        Process indicators from a CSV file
        
        Args:
            csv_path: Path to CSV file
            indicator_column: Column name with indicators
            type_column: Column name with indicator types (optional)
            sources: OSINT sources to use
            
        Returns:
            Dictionary with pipeline results
        """
        print(f"[Pipeline] Loading indicators from CSV: {csv_path}")
        
        # Ingest from CSV
        ingestion_stats = self.ingestion.ingest_from_csv(
            csv_path, 
            indicator_column,
            type_column
        )
        
        print(f"[Pipeline] CSV ingestion: {ingestion_stats}")
        
        # Get valid indicators
        valid_indicators = self.ingestion.get_valid_indicators()
        
        # Process through pipeline
        return self.process_indicators(
            [ind['indicator'] for ind in valid_indicators],
            sources=sources
        )
    
    def get_indicator_profile(self, indicator: str) -> Optional[Dict]:
        """Get complete profile for an indicator"""
        return self.storage.get_indicator_full_profile(indicator)
    
    def get_all_indicators(self, limit: int = 100) -> List[Dict]:
        """Get summary of all indicators"""
        return self.storage.get_all_indicators_summary(limit)
    
    def get_statistics(self) -> Dict:
        """Get platform statistics"""
        return self.storage.get_statistics()
    
    def close(self):
        """Close pipeline and release resources"""
        self.storage.close()


# Example usage and testing
if __name__ == "__main__":
    # Sample indicators for testing
    test_indicators = [
        "8.8.8.8",
        "1.1.1.1",
        "malicious-example.com",
        "google.com",
        "192.0.2.1"  # TEST-NET address
    ]
    
    # Initialize pipeline
    pipeline = CTIPipeline(db_path=':memory:')  # Use in-memory DB for testing
    
    # Process indicators (skip enrichment for quick demo)
    print("=" * 70)
    print("CTI PIPELINE DEMONSTRATION")
    print("=" * 70)
    
    results = pipeline.process_indicators(
        test_indicators,
        skip_enrichment=True  # Set to False to actually enrich
    )
    
    # Display results
    print("\n" + "=" * 70)
    print("PIPELINE RESULTS SUMMARY")
    print("=" * 70)
    
    for result in results['indicators']:
        scoring = result['scoring']
        print(f"\nIndicator: {result['indicator']['indicator']}")
        print(f"  Type: {result['indicator']['type']}")
        print(f"  Risk Level: {scoring['risk_level']} ({scoring['risk_score']:.1f})")
        print(f"  Priority: {scoring['priority_level']} ({scoring['priority_score']:.1f})")
        print(f"  Recommended Action: {scoring['recommended_action']}")
    
    print("\n" + "=" * 70)
    print(f"Total Processing Time: {results['statistics']['pipeline']['duration']:.2f}s")
    print("=" * 70)
    
    pipeline.close()
