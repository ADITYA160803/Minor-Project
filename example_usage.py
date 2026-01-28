# example_usage.py
# Example usage of ThreatScope for demonstration

import logging
from threatscope import ThreatScopePipeline
from database import Database

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

def example_single_indicator():
    """Example: Process a single indicator"""
    print("\n" + "="*60)
    print("EXAMPLE 1: Single Indicator Enrichment")
    print("="*60)
    
    pipeline = ThreatScopePipeline()
    
    # Process a benign IP (Google DNS)
    print("\nProcessing: 8.8.8.8 (Google DNS)")
    result = pipeline.process_indicator('8.8.8.8', 'ipv4', source='example')
    
    if result['status'] == 'completed':
        scores = result['scores']
        print(f"\n✅ Analysis Complete!")
        print(f"   Risk Score: {scores['total_risk_score']:.1f}/100")
        print(f"   Severity: {scores['severity'].upper()}")
        print(f"   Confidence: {scores['confidence']:.1f}%")
        print(f"   Priority: {scores['priority']}/10")
        print(f"\n   Reasoning:")
        for reason in scores.get('reasoning', [])[:3]:
            print(f"   - {reason}")
    else:
        print(f"❌ Error: {result.get('error', 'Unknown error')}")
    
    pipeline.close()


def example_batch_processing():
    """Example: Process multiple indicators"""
    print("\n" + "="*60)
    print("EXAMPLE 2: Batch Processing")
    print("="*60)
    
    pipeline = ThreatScopePipeline()
    
    # Sample indicators
    indicators = [
        {'indicator': '8.8.8.8', 'indicator_type': 'ipv4'},
        {'indicator': '1.1.1.1', 'indicator_type': 'ipv4'},
        {'indicator': 'google.com', 'indicator_type': 'domain'},
    ]
    
    print(f"\nProcessing {len(indicators)} indicators...")
    results = pipeline.process_batch(indicators, source='batch_example')
    
    print(f"\n✅ Batch Processing Complete!")
    print("\nResults Summary:")
    print("-" * 60)
    
    for result in results:
        if result['status'] == 'completed':
            scores = result['scores']
            severity_icon = {
                'critical': '🔴',
                'high': '🟠',
                'medium': '🟡',
                'low': '🟢'
            }.get(scores['severity'], '⚪')
            
            print(f"\n{severity_icon} {result['indicator']}")
            print(f"   Risk: {scores['total_risk_score']:.1f}/100 | "
                  f"Severity: {scores['severity'].upper()} | "
                  f"Confidence: {scores['confidence']:.1f}%")
    
    pipeline.close()


def example_database_query():
    """Example: Query database for indicators"""
    print("\n" + "="*60)
    print("EXAMPLE 3: Database Queries")
    print("="*60)
    
    db = Database()
    
    # Get statistics
    stats = db.get_statistics()
    print("\nDatabase Statistics:")
    print("-" * 60)
    print(f"Total Indicators: {stats['total_indicators']}")
    print(f"Critical Severity: {stats['critical_severity']}")
    print(f"High Severity: {stats['high_severity']}")
    print(f"Medium Severity: {stats['medium_severity']}")
    print(f"Low Severity: {stats['low_severity']}")
    print(f"Average Risk Score: {stats['avg_risk_score']}")
    print(f"Unacknowledged Alerts: {stats['unacknowledged_alerts']}")
    
    # Get high-risk indicators
    high_risk = db.get_indicators_by_severity('high')
    
    if high_risk:
        print(f"\nHigh-Risk Indicators ({len(high_risk)}):")
        print("-" * 60)
        for ind in high_risk[:5]:  # Show first 5
            print(f"  • {ind['indicator']} ({ind['indicator_type']}) - "
                  f"Risk: {ind['risk_score']:.1f}")
    
    db.close()


def example_report_generation():
    """Example: Generate threat intelligence report"""
    print("\n" + "="*60)
    print("EXAMPLE 4: Report Generation")
    print("="*60)
    
    pipeline = ThreatScopePipeline()
    
    # Generate JSON report
    output_file = 'output/threat_report.json'
    print(f"\nGenerating report: {output_file}")
    
    report_path = pipeline.generate_report(output_file, format='json')
    print(f"✅ Report generated: {report_path}")
    
    # Generate CSV report
    csv_file = 'output/indicators.csv'
    print(f"\nGenerating CSV export: {csv_file}")
    csv_path = pipeline.generate_report(csv_file, format='csv')
    print(f"✅ CSV exported: {csv_path}")
    
    pipeline.close()


def example_manual_enrichment():
    """Example: Manual indicator enrichment with detailed output"""
    print("\n" + "="*60)
    print("EXAMPLE 5: Detailed Enrichment Analysis")
    print("="*60)
    
    pipeline = ThreatScopePipeline()
    
    # Try a domain
    domain = 'github.com'
    print(f"\nEnriching domain: {domain}")
    print("-" * 60)
    
    result = pipeline.process_indicator(domain, 'domain', source='manual')
    
    if result['status'] == 'completed':
        print("\n📊 Enrichment Sources:")
        
        providers = result.get('enrichment', {}).get('providers', {})
        for provider_name, provider_data in providers.items():
            print(f"\n   {provider_name.upper()}:")
            if 'error' in provider_data:
                print(f"      ❌ Error: {provider_data['error']}")
            else:
                print(f"      ✅ Data retrieved")
                if 'malicious' in provider_data:
                    print(f"      Malicious: {'Yes' if provider_data['malicious'] else 'No'}")
                if 'pulse_count' in provider_data:
                    print(f"      Threat Pulses: {provider_data['pulse_count']}")
        
        print("\n📈 Risk Assessment:")
        scores = result['scores']
        print(f"   Total Risk Score: {scores['total_risk_score']:.1f}/100")
        print(f"   Severity Level: {scores['severity'].upper()}")
        print(f"   Confidence: {scores['confidence']:.1f}%")
        print(f"   Priority: {scores['priority']}/10")
        
        correlation = result.get('correlation', {})
        if correlation.get('threat_categories'):
            print(f"\n🏷️  Threat Categories:")
            for category in correlation['threat_categories'][:5]:
                print(f"   • {category}")
    
    pipeline.close()


def main():
    """Run all examples"""
    print("\n" + "="*70)
    print(" "*15 + "ThreatScope Usage Examples")
    print("="*70)
    
    try:
        # Run examples
        example_single_indicator()
        example_batch_processing()
        example_database_query()
        example_report_generation()
        example_manual_enrichment()
        
        print("\n" + "="*70)
        print("✅ All examples completed successfully!")
        print("="*70)
        print("\nNext Steps:")
        print("  1. Launch dashboard: streamlit run dashboard.py")
        print("  2. Import your own data via CSV")
        print("  3. Explore the analytics and alerts")
        print("  4. Set up n8n automation (optional)")
        
    except Exception as e:
        print(f"\n❌ Error running examples: {e}")
        print("\nTroubleshooting:")
        print("  1. Ensure API keys are configured in .env or config.py")
        print("  2. Check internet connectivity")
        print("  3. Verify database is initialized (run: python database.py)")
        print("  4. Check logs/threatscope.log for details")


if __name__ == "__main__":
    main()
