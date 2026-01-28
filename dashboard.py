# dashboard.py
# Streamlit dashboard for ThreatScope CTI Platform

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime, timedelta
import json
from database import Database
from threatscope import ThreatScopePipeline
from config import DASHBOARD_CONFIG

# Page configuration
st.set_page_config(
    page_title="ThreatScope - CTI Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    .metric-card {
        background-color: #f0f2f6;
        padding: 20px;
        border-radius: 10px;
        margin: 10px 0;
    }
    .critical { color: #ff4b4b; }
    .high { color: #ff8c00; }
    .medium { color: #ffa500; }
    .low { color: #00cc00; }
</style>
""", unsafe_allow_html=True)


class ThreatScopeDashboard:
    """Main dashboard class"""
    
    def __init__(self):
        self.db = Database()
        if 'pipeline' not in st.session_state:
            st.session_state.pipeline = ThreatScopePipeline()
    
    def render(self):
        """Render the complete dashboard"""
        # Sidebar
        self.render_sidebar()
        
        # Main content
        st.title("🛡️ ThreatScope - Cyber Threat Intelligence Platform")
        st.markdown("*Defensive OSINT-Based Threat Analysis*")
        
        # Navigation tabs
        tab1, tab2, tab3, tab4, tab5 = st.tabs([
            "📊 Overview",
            "🔍 Indicators",
            "🚨 Alerts",
            "📈 Analytics",
            "⚙️ Operations"
        ])
        
        with tab1:
            self.render_overview()
        
        with tab2:
            self.render_indicators()
        
        with tab3:
            self.render_alerts()
        
        with tab4:
            self.render_analytics()
        
        with tab5:
            self.render_operations()
    
    def render_sidebar(self):
        """Render sidebar with filters and actions"""
        st.sidebar.header("🔧 Controls")
        
        # Quick stats
        stats = self.db.get_statistics()
        
        st.sidebar.metric("Total Indicators", stats['total_indicators'])
        st.sidebar.metric("Unacknowledged Alerts", stats['unacknowledged_alerts'])
        
        st.sidebar.markdown("---")
        
        # Filters
        st.sidebar.header("🔍 Filters")
        
        severity_filter = st.sidebar.multiselect(
            "Severity",
            options=['critical', 'high', 'medium', 'low'],
            default=['critical', 'high']
        )
        
        st.session_state.severity_filter = severity_filter
        
        # Quick actions
        st.sidebar.markdown("---")
        st.sidebar.header("⚡ Quick Actions")
        
        if st.sidebar.button("🔄 Refresh Data"):
            st.cache_data.clear()
            st.rerun()
        
        if st.sidebar.button("📥 Export Report"):
            self.export_report()
    
    def render_overview(self):
        """Render overview dashboard"""
        st.header("Threat Intelligence Overview")
        
        # Get statistics
        stats = self.db.get_statistics()
        
        # Metrics row
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            st.metric(
                "Total Indicators",
                stats['total_indicators'],
                delta=None
            )
        
        with col2:
            st.metric(
                "Critical Threats",
                stats['critical_severity'],
                delta=None,
                delta_color="inverse"
            )
        
        with col3:
            st.metric(
                "Average Risk Score",
                f"{stats['avg_risk_score']}/100",
                delta=None
            )
        
        with col4:
            st.metric(
                "Pending Alerts",
                stats['unacknowledged_alerts'],
                delta=None,
                delta_color="inverse"
            )
        
        st.markdown("---")
        
        # Severity distribution
        col1, col2 = st.columns(2)
        
        with col1:
            st.subheader("Severity Distribution")
            
            severity_data = {
                'Severity': ['Critical', 'High', 'Medium', 'Low'],
                'Count': [
                    stats['critical_severity'],
                    stats['high_severity'],
                    stats['medium_severity'],
                    stats['low_severity']
                ]
            }
            
            fig = px.pie(
                severity_data,
                values='Count',
                names='Severity',
                color='Severity',
                color_discrete_map={
                    'Critical': '#ff4b4b',
                    'High': '#ff8c00',
                    'Medium': '#ffa500',
                    'Low': '#00cc00'
                },
                hole=0.4
            )
            
            st.plotly_chart(fig, use_container_width=True)
        
        with col2:
            st.subheader("Risk Score Distribution")
            
            # Get all indicators
            indicators = self.db.get_all_indicators(limit=1000)
            
            if indicators:
                risk_scores = [ind['risk_score'] for ind in indicators]
                
                fig = px.histogram(
                    x=risk_scores,
                    nbins=20,
                    labels={'x': 'Risk Score', 'y': 'Count'},
                    color_discrete_sequence=['#1f77b4']
                )
                
                fig.update_layout(
                    xaxis_range=[0, 100],
                    showlegend=False
                )
                
                st.plotly_chart(fig, use_container_width=True)
        
        # Recent indicators
        st.markdown("---")
        st.subheader("Recent High-Risk Indicators")
        
        high_risk = [ind for ind in indicators if ind['severity'] in ['critical', 'high']][:10]
        
        if high_risk:
            df = pd.DataFrame(high_risk)
            display_cols = ['indicator', 'indicator_type', 'severity', 'risk_score', 
                          'confidence', 'last_seen']
            
            st.dataframe(
                df[display_cols],
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("No high-risk indicators found")
    
    def render_indicators(self):
        """Render indicators view"""
        st.header("Threat Indicators")
        
        # Search and filter
        col1, col2 = st.columns([3, 1])
        
        with col1:
            search_term = st.text_input("🔍 Search indicators", placeholder="Enter IP, domain, or hash...")
        
        with col2:
            sort_by = st.selectbox("Sort by", ['Risk Score', 'Last Seen', 'Severity'])
        
        # Get indicators
        indicators = self.db.get_all_indicators(limit=1000)
        
        # Filter by severity
        if hasattr(st.session_state, 'severity_filter'):
            indicators = [
                ind for ind in indicators 
                if ind['severity'] in st.session_state.severity_filter
            ]
        
        # Search filter
        if search_term:
            indicators = [
                ind for ind in indicators
                if search_term.lower() in ind['indicator'].lower()
            ]
        
        # Display count
        st.write(f"Showing {len(indicators)} indicators")
        
        # Indicators table
        if indicators:
            df = pd.DataFrame(indicators)
            
            # Format columns
            display_cols = [
                'indicator', 'indicator_type', 'severity', 'risk_score',
                'confidence', 'priority', 'status', 'last_seen'
            ]
            
            # Color code severity
            def color_severity(val):
                colors = {
                    'critical': 'background-color: #ff4b4b; color: white',
                    'high': 'background-color: #ff8c00; color: white',
                    'medium': 'background-color: #ffa500; color: white',
                    'low': 'background-color: #00cc00; color: white'
                }
                return colors.get(val, '')
            
            styled_df = df[display_cols].style.applymap(
                color_severity,
                subset=['severity']
            )
            
            st.dataframe(styled_df, use_container_width=True, hide_index=True)
            
            # Indicator details
            st.markdown("---")
            st.subheader("Indicator Details")
            
            selected_indicator = st.selectbox(
                "Select indicator for details",
                options=[ind['indicator'] for ind in indicators]
            )
            
            if selected_indicator:
                self.show_indicator_details(selected_indicator)
        
        else:
            st.info("No indicators match the current filters")
    
    def show_indicator_details(self, indicator: str):
        """Show detailed view of an indicator"""
        indicator_id = self.db.get_indicator_id(indicator)
        
        if indicator_id:
            ind_data = self.db.get_indicator(indicator_id)
            enrichments = self.db.get_enrichments(indicator_id)
            
            col1, col2 = st.columns(2)
            
            with col1:
                st.markdown("### Basic Information")
                st.write(f"**Indicator:** {ind_data['indicator']}")
                st.write(f"**Type:** {ind_data['indicator_type']}")
                st.write(f"**Source:** {ind_data['source']}")
                st.write(f"**First Seen:** {ind_data['first_seen']}")
                st.write(f"**Last Seen:** {ind_data['last_seen']}")
            
            with col2:
                st.markdown("### Risk Assessment")
                st.write(f"**Risk Score:** {ind_data['risk_score']:.1f}/100")
                st.write(f"**Severity:** {ind_data['severity'].upper()}")
                st.write(f"**Confidence:** {ind_data['confidence']:.1f}%")
                st.write(f"**Priority:** {ind_data['priority']}/10")
                st.write(f"**Status:** {ind_data['status']}")
            
            # Enrichment data
            if enrichments:
                st.markdown("### Enrichment Data")
                
                for enrich in enrichments:
                    with st.expander(f"Source: {enrich['source'].upper()}"):
                        st.write(f"**Malicious:** {'Yes' if enrich['malicious'] else 'No'}")
                        st.write(f"**Reputation Score:** {enrich['reputation_score']}")
                        st.write(f"**Total Reports:** {enrich['total_reports']}")
                        st.write(f"**Country:** {enrich['country_code']}")
                        st.write(f"**ISP:** {enrich['isp']}")
                        
                        try:
                            categories = json.loads(enrich['threat_categories'])
                            if categories:
                                st.write(f"**Threat Categories:** {', '.join(categories)}")
                        except:
                            pass
            
            # Enrichment data from JSON
            try:
                enrichment_json = json.loads(ind_data.get('enrichment_data', '{}'))
                if enrichment_json.get('threat_categories'):
                    st.markdown("### Threat Categories")
                    st.write(", ".join(enrichment_json['threat_categories']))
            except:
                pass
    
    def render_alerts(self):
        """Render alerts view"""
        st.header("Security Alerts")
        
        # Get alerts
        alerts = self.db.get_alerts(acknowledged=False)
        
        if alerts:
            st.write(f"**{len(alerts)} unacknowledged alerts**")
            
            for alert in alerts:
                severity_color = {
                    'critical': '🔴',
                    'high': '🟠',
                    'medium': '🟡',
                    'low': '🟢'
                }.get(alert['severity'], '⚪')
                
                with st.expander(f"{severity_color} {alert['title']} - {alert['triggered_at'][:19]}"):
                    st.write(f"**Type:** {alert['alert_type']}")
                    st.write(f"**Severity:** {alert['severity'].upper()}")
                    st.write(f"**Description:** {alert['description']}")
                    
                    col1, col2 = st.columns([1, 3])
                    
                    with col1:
                        if st.button(f"Acknowledge", key=f"ack_{alert['id']}"):
                            self.db.acknowledge_alert(alert['id'], "dashboard_user")
                            st.success("Alert acknowledged")
                            st.rerun()
        else:
            st.success("No pending alerts")
    
    def render_analytics(self):
        """Render analytics view"""
        st.header("Threat Analytics")
        
        indicators = self.db.get_all_indicators(limit=1000)
        
        if not indicators:
            st.info("No data available for analytics")
            return
        
        # Threat category analysis
        st.subheader("Top Threat Categories")
        
        all_categories = []
        for ind in indicators:
            try:
                enrichment = json.loads(ind.get('enrichment_data', '{}'))
                all_categories.extend(enrichment.get('threat_categories', []))
            except:
                pass
        
        if all_categories:
            from collections import Counter
            category_counts = Counter(all_categories).most_common(10)
            
            cat_df = pd.DataFrame(category_counts, columns=['Category', 'Count'])
            
            fig = px.bar(
                cat_df,
                x='Category',
                y='Count',
                color='Count',
                color_continuous_scale='Reds'
            )
            
            st.plotly_chart(fig, use_container_width=True)
        
        # Geographic distribution
        st.subheader("Geographic Threat Distribution")
        
        countries = []
        for ind in indicators:
            try:
                enrichment = json.loads(ind.get('enrichment_data', '{}'))
                country_list = enrichment.get('countries', [])
                countries.extend(country_list)
            except:
                pass
        
        if countries:
            from collections import Counter
            country_counts = Counter(countries).most_common(15)
            
            country_df = pd.DataFrame(country_counts, columns=['Country', 'Count'])
            
            fig = px.bar(
                country_df,
                x='Country',
                y='Count',
                color='Count',
                color_continuous_scale='Blues'
            )
            
            st.plotly_chart(fig, use_container_width=True)
    
    def render_operations(self):
        """Render operations view"""
        st.header("Operations & Management")
        
        # Indicator ingestion
        st.subheader("📥 Ingest Indicators")
        
        uploaded_file = st.file_uploader(
            "Upload CSV file with indicators",
            type=['csv'],
            help="CSV should have columns: indicator, type, source, timestamp"
        )
        
        if uploaded_file:
            if st.button("Process File"):
                with st.spinner("Processing indicators..."):
                    # Save uploaded file temporarily
                    temp_path = f"/tmp/{uploaded_file.name}"
                    with open(temp_path, 'wb') as f:
                        f.write(uploaded_file.getvalue())
                    
                    # Ingest
                    stats = st.session_state.pipeline.ingest_indicators(temp_path)
                    
                    st.success("Ingestion complete!")
                    st.json(stats)
        
        st.markdown("---")
        
        # Manual indicator submission
        st.subheader("➕ Add Single Indicator")
        
        col1, col2 = st.columns(2)
        
        with col1:
            manual_indicator = st.text_input("Indicator value")
        
        with col2:
            manual_type = st.selectbox(
                "Type",
                options=['ipv4', 'domain', 'url', 'hash_md5', 'hash_sha256']
            )
        
        if st.button("Enrich & Analyze"):
            if manual_indicator:
                with st.spinner(f"Analyzing {manual_indicator}..."):
                    result = st.session_state.pipeline.process_indicator(
                        manual_indicator,
                        manual_type,
                        source="manual_submission"
                    )
                    
                    if result['status'] == 'completed':
                        st.success("Analysis complete!")
                        
                        scores = result.get('scores', {})
                        
                        col1, col2, col3 = st.columns(3)
                        col1.metric("Risk Score", f"{scores.get('total_risk_score', 0):.1f}/100")
                        col2.metric("Severity", scores.get('severity', 'unknown').upper())
                        col3.metric("Confidence", f"{scores.get('confidence', 0):.1f}%")
                        
                        with st.expander("View Full Results"):
                            st.json(result)
                    else:
                        st.error(f"Error: {result.get('error', 'Unknown error')}")
        
        st.markdown("---")
        
        # Export
        st.subheader("📤 Export Data")
        
        export_format = st.selectbox("Format", options=['JSON', 'CSV'])
        
        if st.button("Generate Report"):
            with st.spinner("Generating report..."):
                output_path = f"/tmp/threatscope_report.{export_format.lower()}"
                st.session_state.pipeline.generate_report(output_path, export_format.lower())
                
                with open(output_path, 'rb') as f:
                    st.download_button(
                        label=f"Download {export_format} Report",
                        data=f.read(),
                        file_name=f"threatscope_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{export_format.lower()}",
                        mime='application/octet-stream'
                    )
    
    def export_report(self):
        """Export comprehensive report"""
        st.sidebar.info("Generating report...")
        # Implementation here


def main():
    """Main dashboard entry point"""
    dashboard = ThreatScopeDashboard()
    dashboard.render()


if __name__ == "__main__":
    main()
