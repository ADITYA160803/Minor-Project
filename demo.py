"""
OSINT CTI Platform - Demonstration Script
Shows platform capabilities with sample data
"""

import sys
import os
import time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from pipeline import CTIPipeline
import json


def print_banner():
    """Print demo banner"""
    banner = """
╔═══════════════════════════════════════════════════════════════╗
║                                                                ║
║        🛡️  OSINT CYBER THREAT INTELLIGENCE PLATFORM 🛡️        ║
║                                                                ║
║            Defensive Intelligence • SOC Support                ║
║                                                                ║
╚═══════════════════════════════════════════════════════════════╝
    """
    print(banner)


def demo_basic_processing():
    """Demo basic indicator processing"""
    print("\n" + "="*70)
    print("DEMO 1: Basic Indicator Processing")
    print("="*70)
    
    # Sample indicators
    indicators = [
        "8.8.8.8",           # Google DNS (benign)
        "1.1.1.1",           # Cloudflare DNS (benign)
        "example.com",       # Reserved domain (benign)
    ]
    
    print(f"\n📥 Processing {len(indicators)} indicators...")
    for ind in indicators:
        print(f"  • {ind}")
    
    # Initialize pipeline
    pipeline = CTIPipeline(db_path='demo_database.db')
    
    # Process with enrichment (set skip_enrichment=True for faster demo)
    print("\n⚙️  Running CTI pipeline (this may take a moment)...")
    results = pipeline.process_indicators(
        indicators,
        skip_enrichment=True  # Set to False to actually query OSINT sources
    )
    
    # Display results
    print("\n" + "="*70)
    print("RESULTS")
    print("="*70)
    
    for result in results['indicators']:
        indicator = result['indicator']['indicator']
        scoring = result['scoring']
        
        print(f"\n🎯 Indicator: {indicator}")
        print(f"   Type: {result['indicator']['type'].upper()}")
        print(f"   Risk Level: {scoring['risk_level'].upper()} ({scoring['risk_score']:.1f}/100)")
        print(f"   Severity: {scoring['severity_level'].upper()} ({scoring['severity_score']:.1f}/100)")
        print(f"   Confidence: {scoring['confidence_level'].upper()} ({scoring['confidence_score']:.1f}/100)")
        print(f"   Priority: {scoring['priority_level'].upper()} ({scoring['priority_score']:.1f}/100)")
        print(f"   📋 Recommended Action: {scoring['recommended_action'].replace('_', ' ').upper()}")
    
    # Statistics
    print("\n" + "="*70)
    print("PIPELINE STATISTICS")
    print("="*70)
    
    stats = results['statistics']['pipeline']
    print(f"  ⏱️  Processing Time: {stats['duration']:.2f} seconds")
    print(f"  ✅ Indicators Processed: {stats['indicators_processed']}")
    print(f"  🔍 Indicators Enriched: {stats['indicators_enriched']}")
    print(f"  📊 Indicators Scored: {stats['indicators_scored']}")
    
    pipeline.close()
    return results


def demo_csv_processing():
    """Demo CSV file processing"""
    print("\n\n" + "="*70)
    print("DEMO 2: CSV File Processing")
    print("="*70)
    
    csv_path = 'data/sample_indicators.csv'
    
    if not os.path.exists(csv_path):
        print(f"\n⚠️  Sample CSV not found at {csv_path}")
        print("   Skipping CSV demo")
        return
    
    print(f"\n📄 Loading indicators from: {csv_path}")
    
    pipeline = CTIPipeline(db_path='demo_database.db')
    
    print("\n⚙️  Processing CSV file...")
    results = pipeline.process_csv(
        csv_path,
        indicator_column='indicator',
        type_column='type',
        sources=None  # Use all available sources
    )
    
    # Display top threats
    print("\n" + "="*70)
    print("TOP PRIORITY THREATS")
    print("="*70)
    
    # Sort by priority score
    sorted_results = sorted(
        results['indicators'],
        key=lambda x: x['scoring']['priority_score'],
        reverse=True
    )[:5]  # Top 5
    
    for idx, result in enumerate(sorted_results, 1):
        indicator = result['indicator']['indicator']
        scoring = result['scoring']
        
        print(f"\n#{idx} - {indicator}")
        print(f"     Priority: {scoring['priority_level'].upper()} ({scoring['priority_score']:.1f})")
        print(f"     Risk: {scoring['risk_level'].upper()}")
        print(f"     Action: {scoring['recommended_action']}")
    
    pipeline.close()


def demo_indicator_lookup():
    """Demo detailed indicator lookup"""
    print("\n\n" + "="*70)
    print("DEMO 3: Detailed Indicator Lookup")
    print("="*70)
    
    pipeline = CTIPipeline(db_path='demo_database.db')
    
    # Get all indicators
    all_indicators = pipeline.get_all_indicators(limit=10)
    
    if not all_indicators:
        print("\n⚠️  No indicators in database. Run demos 1 or 2 first.")
        pipeline.close()
        return
    
    # Look up first indicator
    first_indicator = all_indicators[0]['indicator']
    
    print(f"\n🔎 Looking up: {first_indicator}")
    
    profile = pipeline.get_indicator_profile(first_indicator)
    
    if profile:
        print("\n📊 COMPLETE INDICATOR PROFILE")
        print("="*70)
        
        # Basic info
        print(f"\nIndicator: {profile['indicator']}")
        print(f"Type: {profile['type'].upper()}")
        print(f"First Seen: {profile['first_seen']}")
        print(f"Last Updated: {profile['last_updated']}")
        
        # Latest scoring
        if 'scoring' in profile:
            scoring = profile['scoring']
            print(f"\n🎯 THREAT ASSESSMENT")
            print(f"   Risk: {scoring['risk_level'].upper()} ({scoring['risk_score']:.1f})")
            print(f"   Priority: {scoring['priority_level'].upper()} ({scoring['priority_score']:.1f})")
            print(f"   Action: {scoring['recommended_action']}")
            
            # Score breakdown
            breakdown = json.loads(scoring['score_breakdown'])
            print(f"\n📈 SCORE BREAKDOWN")
            for component, score in breakdown.items():
                print(f"   {component.replace('_', ' ').title()}: {score:.1f}")
        
        # Enrichment sources
        if 'enrichment' in profile and profile['enrichment']:
            print(f"\n🔍 OSINT SOURCES ({len(profile['enrichment'])})")
            for enrichment in profile['enrichment']:
                source = enrichment['source']
                success = "✅" if enrichment['success'] else "❌"
                print(f"   {success} {source}")
    
    pipeline.close()


def demo_statistics():
    """Demo platform statistics"""
    print("\n\n" + "="*70)
    print("DEMO 4: Platform Statistics")
    print("="*70)
    
    pipeline = CTIPipeline(db_path='demo_database.db')
    
    stats = pipeline.get_statistics()
    
    print(f"\n📊 PLATFORM OVERVIEW")
    print(f"   Total Indicators: {stats.get('total_indicators', 0)}")
    
    # By type
    by_type = stats.get('by_type', {})
    if by_type:
        print(f"\n🔢 INDICATORS BY TYPE")
        for itype, count in by_type.items():
            print(f"   {itype.upper()}: {count}")
    
    # By risk level
    by_risk = stats.get('by_risk_level', {})
    if by_risk:
        print(f"\n⚠️  INDICATORS BY RISK LEVEL")
        risk_order = ['critical', 'high', 'medium', 'low', 'clean']
        for level in risk_order:
            count = by_risk.get(level, 0)
            if count > 0:
                emoji = "🔴" if level == 'critical' else "🟠" if level == 'high' else "🟡" if level == 'medium' else "🟢"
                print(f"   {emoji} {level.upper()}: {count}")
    
    pipeline.close()


def main():
    """Run comprehensive demonstration"""
    print_banner()
    
    print("\n🚀 Starting comprehensive platform demonstration...")
    print("\nThis demo will showcase:")
    print("  1. Basic indicator processing")
    print("  2. CSV file processing")
    print("  3. Detailed indicator lookup")
    print("  4. Platform statistics")
    
    input("\n📌 Press Enter to begin demo 1...")
    demo_basic_processing()
    
    input("\n📌 Press Enter to continue to demo 2...")
    demo_csv_processing()
    
    input("\n📌 Press Enter to continue to demo 3...")
    demo_indicator_lookup()
    
    input("\n📌 Press Enter to continue to demo 4...")
    demo_statistics()
    
    print("\n\n" + "="*70)
    print("✅ DEMONSTRATION COMPLETE")
    print("="*70)
    
    print("\n🎓 Next Steps:")
    print("  1. Start the dashboard: streamlit run src/dashboard.py")
    print("  2. Process your own indicators")
    print("  3. Explore the 3D visualizations")
    print("  4. Review the comprehensive documentation")
    
    print("\n💡 Tips:")
    print("  • Add AbuseIPDB API key in config/config.py for better results")
    print("  • Use the dashboard for interactive analysis")
    print("  • Run tests with: python tests/test_suite.py")
    print("  • Read README.md for detailed usage instructions")
    
    print("\n" + "="*70)
    print("Thank you for exploring the OSINT CTI Platform!")
    print("="*70 + "\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️  Demo interrupted by user")
    except Exception as e:
        print(f"\n\n❌ Error during demo: {str(e)}")
        import traceback
        traceback.print_exc()
