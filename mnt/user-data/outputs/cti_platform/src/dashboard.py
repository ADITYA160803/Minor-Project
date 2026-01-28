"""
OSINT CTI Platform - Advanced Dashboard
Modern analyst-facing dashboard with 3D visualizations
"""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime, timedelta
import json
import sys
import os

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from pipeline import CTIPipeline
from storage import CTIStorage


# Page configuration
st.set_page_config(
    page_title="OSINT CTI Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for dark cybersecurity theme
st.markdown("""
<style>
    /* Main theme */
    .stApp {
        background: linear-gradient(135deg, #0a0e27 0%, #1a1f3a 100%);
    }
    
    /* Headers */
    h1, h2, h3 {
        color: #00f5ff !important;
        font-family: 'Courier New', monospace;
        text-shadow: 0 0 10px rgba(0, 245, 255, 0.5);
    }
    
    /* Metrics */
    [data-testid="stMetricValue"] {
        color: #00f5ff !important;
        font-size: 2rem !important;
        font-weight: bold;
    }
    
    [data-testid="stMetricLabel"] {
        color: #8892b0 !important;
    }
    
    /* Cards */
    .css-1r6slb0 {
        background: rgba(17, 25, 40, 0.75);
        border: 1px solid rgba(0, 245, 255, 0.3);
        border-radius: 10px;
        backdrop-filter: blur(10px);
    }
    
    /* Tables */
    .dataframe {
        border: 1px solid rgba(0, 245, 255, 0.3) !important;
    }
    
    /* Buttons */
    .stButton > button {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        color: white;
        border: none;
        border-radius: 5px;
        padding: 0.5rem 2rem;
        font-weight: bold;
        transition: all 0.3s;
    }
    
    .stButton > button:hover {
        transform: translateY(-2px);
        box-shadow: 0 5px 20px rgba(102, 126, 234, 0.4);
    }
    
    /* Sidebar */
    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0f1419 0%, #1a1f3a 100%);
        border-right: 1px solid rgba(0, 245, 255, 0.2);
    }
    
    /* Success/Warning/Error boxes */
    .stAlert {
        border-left: 4px solid #00f5ff;
    }
</style>
""", unsafe_allow_html=True)


def initialize_session_state():
    """Initialize session state variables"""
    if 'pipeline' not in st.session_state:
        st.session_state.pipeline = CTIPipeline(db_path='cti_platform.db')
    if 'indicators_data' not in st.session_state:
        st.session_state.indicators_data = []
    if 'selected_indicator' not in st.session_state:
        st.session_state.selected_indicator = None


def create_risk_distribution_chart(data):
    """Create 3D risk distribution visualization"""
    if not data:
        return None
    
    df = pd.DataFrame(data)
    
    # Count by risk level
    risk_counts = df['risk_level'].value_counts().reset_index()
    risk_counts.columns = ['Risk Level', 'Count']
    
    # Color mapping
    color_map = {
        'clean': '#00ff00',
        'low': '#90EE90',
        'medium': '#FFD700',
        'high': '#FF6347',
        'critical': '#FF0000'
    }
    
    colors = [color_map.get(level, '#808080') for level in risk_counts['Risk Level']]
    
    fig = go.Figure(data=[
        go.Bar(
            x=risk_counts['Risk Level'],
            y=risk_counts['Count'],
            marker=dict(
                color=colors,
                line=dict(color='rgba(0, 245, 255, 0.8)', width=2)
            ),
            text=risk_counts['Count'],
            textposition='auto',
        )
    ])
    
    fig.update_layout(
        title="Risk Distribution",
        xaxis_title="Risk Level",
        yaxis_title="Count",
        plot_bgcolor='rgba(0,0,0,0)',
        paper_bgcolor='rgba(0,0,0,0)',
        font=dict(color='#00f5ff'),
        height=400
    )
    
    return fig


def create_3d_threat_globe(data):
    """Create 3D globe visualization of threat origins"""
    if not data:
        return None
    
    # Extract geolocation data
    geo_data = []
    for item in data:
        # Try to get correlation data
        try:
            profile = st.session_state.pipeline.get_indicator_profile(item['indicator'])
            if profile and 'correlation' in profile:
                corr_str = profile['correlation'].get('geolocation', '{}')
                geo = json.loads(corr_str) if isinstance(corr_str, str) else corr_str
                
                if geo.get('country_code'):
                    geo_data.append({
                        'country': geo.get('country_code', 'Unknown'),
                        'risk_score': item.get('risk_score', 0),
                        'indicator': item['indicator']
                    })
        except:
            pass
    
    if not geo_data:
        return None
    
    df_geo = pd.DataFrame(geo_data)
    
    # Aggregate by country
    country_stats = df_geo.groupby('country').agg({
        'risk_score': 'mean',
        'indicator': 'count'
    }).reset_index()
    country_stats.columns = ['Country', 'Avg Risk Score', 'Threat Count']
    
    fig = go.Figure(data=go.Scattergeo(
        locations=country_stats['Country'],
        locationmode='ISO-3',
        text=country_stats['Country'] + '<br>Threats: ' + country_stats['Threat Count'].astype(str),
        marker=dict(
            size=country_stats['Threat Count'] * 5,
            color=country_stats['Avg Risk Score'],
            colorscale='Reds',
            showscale=True,
            colorbar=dict(title="Risk Score"),
            line=dict(width=1, color='rgba(0, 245, 255, 0.8)')
        )
    ))
    
    fig.update_layout(
        title="Global Threat Distribution",
        geo=dict(
            projection_type='orthographic',
            showland=True,
            landcolor='#0a0e27',
            bgcolor='rgba(0,0,0,0)',
            showocean=True,
            oceancolor='#020617',
            showcountries=True,
            countrycolor='rgba(0, 245, 255, 0.3)'
        ),
        paper_bgcolor='rgba(0,0,0,0)',
        font=dict(color='#00f5ff'),
        height=500
    )
    
    return fig


def create_priority_timeline(data):
    """Create timeline of threat priorities"""
    if not data:
        return None
    
    df = pd.DataFrame(data)
    
    # Add timestamp (simulate for demo)
    df['timestamp'] = pd.date_range(
        end=datetime.now(),
        periods=len(df),
        freq='H'
    )
    
    fig = go.Figure()
    
    # Color by priority level
    priority_colors = {
        'critical': '#FF0000',
        'high': '#FF6347',
        'medium': '#FFD700',
        'low': '#90EE90',
        'informational': '#808080'
    }
    
    for priority in df['priority_level'].unique():
        priority_data = df[df['priority_level'] == priority]
        
        fig.add_trace(go.Scatter(
            x=priority_data['timestamp'],
            y=priority_data['priority_score'],
            mode='markers+lines',
            name=priority.upper(),
            marker=dict(
                size=10,
                color=priority_colors.get(priority, '#808080'),
                line=dict(color='rgba(0, 245, 255, 0.5)', width=1)
            ),
            line=dict(color=priority_colors.get(priority, '#808080'), width=2),
            hovertemplate='<b>%{text}</b><br>Priority: %{y:.1f}<br>%{x}<extra></extra>',
            text=priority_data['indicator']
        ))
    
    fig.update_layout(
        title="Threat Priority Timeline",
        xaxis_title="Time",
        yaxis_title="Priority Score",
        plot_bgcolor='rgba(0,0,0,0)',
        paper_bgcolor='rgba(0,0,0,0)',
        font=dict(color='#00f5ff'),
        height=400,
        hovermode='closest'
    )
    
    return fig


def create_3d_scatter_analysis(data):
    """Create 3D scatter plot of Risk vs Severity vs Confidence"""
    if not data:
        return None
    
    df = pd.DataFrame(data)
    
    # Color by risk level
    color_map = {
        'clean': 0,
        'low': 1,
        'medium': 2,
        'high': 3,
        'critical': 4
    }
    
    df['risk_numeric'] = df['risk_level'].map(color_map)
    
    fig = go.Figure(data=[go.Scatter3d(
        x=df['risk_score'],
        y=df['severity_score'],
        z=df['confidence_score'],
        mode='markers',
        marker=dict(
            size=8,
            color=df['risk_numeric'],
            colorscale='Portland',
            showscale=True,
            colorbar=dict(
                title="Risk Level",
                tickvals=[0, 1, 2, 3, 4],
                ticktext=['Clean', 'Low', 'Medium', 'High', 'Critical']
            ),
            line=dict(color='rgba(0, 245, 255, 0.3)', width=0.5)
        ),
        text=df['indicator'],
        hovertemplate='<b>%{text}</b><br>Risk: %{x:.1f}<br>Severity: %{y:.1f}<br>Confidence: %{z:.1f}<extra></extra>'
    )])
    
    fig.update_layout(
        title="3D Threat Analysis Space",
        scene=dict(
            xaxis=dict(title='Risk Score', backgroundcolor='rgba(0,0,0,0)', gridcolor='rgba(0, 245, 255, 0.2)'),
            yaxis=dict(title='Severity Score', backgroundcolor='rgba(0,0,0,0)', gridcolor='rgba(0, 245, 255, 0.2)'),
            zaxis=dict(title='Confidence Score', backgroundcolor='rgba(0,0,0,0)', gridcolor='rgba(0, 245, 255, 0.2)'),
            bgcolor='rgba(0,0,0,0)'
        ),
        paper_bgcolor='rgba(0,0,0,0)',
        font=dict(color='#00f5ff'),
        height=600
    )
    
    return fig


def main():
    """Main dashboard application"""
    initialize_session_state()
    
    # Header
    st.markdown("""
    <h1 style='text-align: center; margin-bottom: 0;'>
        🛡️ OSINT CYBER THREAT INTELLIGENCE PLATFORM
    </h1>
    <p style='text-align: center; color: #8892b0; font-family: monospace;'>
        Defensive Intelligence • Real-time Analysis • SOC Support
    </p>
    """, unsafe_allow_html=True)
    
    st.markdown("---")
    
    # Sidebar
    with st.sidebar:
        st.markdown("### ⚙️ CONTROL PANEL")
        
        # Mode selection
        mode = st.radio(
            "Operation Mode",
            ["Dashboard", "Analyze Indicators", "Indicator Lookup", "Statistics"]
        )
        
        st.markdown("---")
        st.markdown("### 📊 System Status")
        stats = st.session_state.pipeline.get_statistics()
        st.metric("Total Indicators", stats.get('total_indicators', 0))
        
        risk_stats = stats.get('by_risk_level', {})
        if risk_stats:
            critical_count = risk_stats.get('critical', 0) + risk_stats.get('high', 0)
            st.metric("High/Critical Threats", critical_count)
    
    # Main content area
    if mode == "Dashboard":
        show_dashboard()
    elif mode == "Analyze Indicators":
        show_analysis_interface()
    elif mode == "Indicator Lookup":
        show_lookup_interface()
    elif mode == "Statistics":
        show_statistics()


def show_dashboard():
    """Show main dashboard view"""
    st.markdown("## 📊 Threat Intelligence Dashboard")
    
    # Get all indicators
    indicators = st.session_state.pipeline.get_all_indicators(limit=200)
    
    if not indicators:
        st.info("No indicators in database. Use 'Analyze Indicators' to process indicators.")
        return
    
    # Key metrics
    col1, col2, col3, col4, col5 = st.columns(5)
    
    with col1:
        st.metric("Total Indicators", len(indicators))
    
    with col2:
        critical = len([i for i in indicators if i.get('risk_level') == 'critical'])
        st.metric("Critical", critical, delta=None if critical == 0 else f"+{critical}")
    
    with col3:
        high = len([i for i in indicators if i.get('risk_level') == 'high'])
        st.metric("High Risk", high)
    
    with col4:
        avg_risk = sum([i.get('risk_score', 0) for i in indicators]) / len(indicators) if indicators else 0
        st.metric("Avg Risk Score", f"{avg_risk:.1f}")
    
    with col5:
        avg_priority = sum([i.get('priority_score', 0) for i in indicators]) / len(indicators) if indicators else 0
        st.metric("Avg Priority", f"{avg_priority:.1f}")
    
    st.markdown("---")
    
    # Visualizations
    col_left, col_right = st.columns(2)
    
    with col_left:
        # Risk distribution
        fig_risk = create_risk_distribution_chart(indicators)
        if fig_risk:
            st.plotly_chart(fig_risk, use_container_width=True)
        
        # Priority timeline
        fig_timeline = create_priority_timeline(indicators)
        if fig_timeline:
            st.plotly_chart(fig_timeline, use_container_width=True)
    
    with col_right:
        # 3D Threat globe
        fig_globe = create_3d_threat_globe(indicators)
        if fig_globe:
            st.plotly_chart(fig_globe, use_container_width=True)
        else:
            st.info("Geographic data not available for current indicators")
    
    # 3D Scatter Analysis (full width)
    st.markdown("### 3D Threat Analysis Space")
    fig_3d = create_3d_scatter_analysis(indicators)
    if fig_3d:
        st.plotly_chart(fig_3d, use_container_width=True)
    
    # Indicators table
    st.markdown("### 🎯 Active Threats")
    
    # Filter controls
    col_filter1, col_filter2 = st.columns(2)
    with col_filter1:
        risk_filter = st.multiselect(
            "Filter by Risk Level",
            ['clean', 'low', 'medium', 'high', 'critical'],
            default=['high', 'critical']
        )
    
    with col_filter2:
        priority_filter = st.multiselect(
            "Filter by Priority",
            ['informational', 'low', 'medium', 'high', 'critical'],
            default=['high', 'critical']
        )
    
    # Filter data
    filtered = [
        i for i in indicators
        if i.get('risk_level') in risk_filter or i.get('priority_level') in priority_filter
    ]
    
    if filtered:
        df = pd.DataFrame(filtered)
        
        # Format for display
        display_df = df[['indicator', 'type', 'risk_level', 'severity_level', 
                        'priority_level', 'recommended_action']].copy()
        display_df.columns = ['Indicator', 'Type', 'Risk', 'Severity', 'Priority', 'Action']
        
        st.dataframe(
            display_df,
            use_container_width=True,
            height=400
        )
    else:
        st.info("No indicators match the selected filters")


def show_analysis_interface():
    """Show indicator analysis interface"""
    st.markdown("## 🔍 Analyze New Indicators")
    
    # Input methods
    input_method = st.radio(
        "Input Method",
        ["Manual Entry", "CSV Upload"]
    )
    
    if input_method == "Manual Entry":
        indicators_text = st.text_area(
            "Enter indicators (one per line)",
            height=150,
            placeholder="8.8.8.8\nmalicious-domain.com\n192.0.2.1"
        )
        
        col1, col2 = st.columns([1, 4])
        with col1:
            analyze_button = st.button("🚀 Analyze", type="primary")
        
        if analyze_button and indicators_text:
            indicators_list = [i.strip() for i in indicators_text.split('\n') if i.strip()]
            
            with st.spinner("Processing indicators through CTI pipeline..."):
                results = st.session_state.pipeline.process_indicators(
                    indicators_list,
                    skip_enrichment=False  # Set to True for faster demo
                )
            
            st.success(f"✅ Processed {len(results['indicators'])} indicators successfully!")
            
            # Show results
            for result in results['indicators']:
                with st.expander(f"📌 {result['indicator']['indicator']}"):
                    col1, col2, col3 = st.columns(3)
                    
                    scoring = result['scoring']
                    with col1:
                        st.metric("Risk Level", scoring['risk_level'])
                        st.metric("Risk Score", f"{scoring['risk_score']:.1f}")
                    
                    with col2:
                        st.metric("Priority", scoring['priority_level'])
                        st.metric("Priority Score", f"{scoring['priority_score']:.1f}")
                    
                    with col3:
                        st.metric("Confidence", scoring['confidence_level'])
                        st.metric("Confidence Score", f"{scoring['confidence_score']:.1f}")
                    
                    st.markdown(f"**Recommended Action:** `{scoring['recommended_action']}`")
    
    else:  # CSV Upload
        uploaded_file = st.file_uploader("Upload CSV file", type=['csv'])
        
        if uploaded_file:
            st.info("CSV upload feature - save file and process")
            # Implementation would save file and call process_csv


def show_lookup_interface():
    """Show indicator lookup interface"""
    st.markdown("## 🔎 Indicator Lookup")
    
    indicator = st.text_input("Enter indicator to lookup", placeholder="8.8.8.8 or example.com")
    
    if st.button("Search") and indicator:
        profile = st.session_state.pipeline.get_indicator_profile(indicator)
        
        if profile:
            st.success(f"Found profile for {indicator}")
            
            # Get latest scoring
            if 'scoring' in profile:
                scoring_data = profile['scoring']
                
                col1, col2, col3, col4 = st.columns(4)
                
                with col1:
                    st.metric("Risk", scoring_data.get('risk_level', 'N/A'))
                with col2:
                    st.metric("Severity", scoring_data.get('severity_level', 'N/A'))
                with col3:
                    st.metric("Priority", scoring_data.get('priority_level', 'N/A'))
                with col4:
                    st.metric("Confidence", scoring_data.get('confidence_level', 'N/A'))
                
                st.markdown("---")
                st.markdown(f"**Recommended Action:** `{scoring_data.get('recommended_action', 'N/A')}`")
            
            # Show enrichment details
            with st.expander("📡 Enrichment Details"):
                if 'enrichment' in profile:
                    for enrich in profile['enrichment']:
                        st.json(json.loads(enrich.get('data', '{}')) if isinstance(enrich.get('data'), str) else enrich.get('data', {}))
        else:
            st.warning(f"No profile found for {indicator}")


def show_statistics():
    """Show platform statistics"""
    st.markdown("## 📈 Platform Statistics")
    
    stats = st.session_state.pipeline.get_statistics()
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown("### Indicators by Type")
        type_stats = stats.get('by_type', {})
        if type_stats:
            fig = px.pie(
                values=list(type_stats.values()),
                names=list(type_stats.keys()),
                color_discrete_sequence=['#667eea', '#764ba2']
            )
            fig.update_layout(
                paper_bgcolor='rgba(0,0,0,0)',
                font=dict(color='#00f5ff')
            )
            st.plotly_chart(fig, use_container_width=True)
    
    with col2:
        st.markdown("### Indicators by Risk Level")
        risk_stats = stats.get('by_risk_level', {})
        if risk_stats:
            fig = px.bar(
                x=list(risk_stats.keys()),
                y=list(risk_stats.values()),
                color=list(risk_stats.keys()),
                color_discrete_map={
                    'clean': '#00ff00',
                    'low': '#90EE90',
                    'medium': '#FFD700',
                    'high': '#FF6347',
                    'critical': '#FF0000'
                }
            )
            fig.update_layout(
                showlegend=False,
                paper_bgcolor='rgba(0,0,0,0)',
                plot_bgcolor='rgba(0,0,0,0)',
                font=dict(color='#00f5ff')
            )
            st.plotly_chart(fig, use_container_width=True)


if __name__ == "__main__":
    main()
