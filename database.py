# database.py
# Database models and operations for ThreatScope

import sqlite3
from datetime import datetime
from typing import List, Dict, Optional, Any
from dataclasses import dataclass, asdict
import json
import logging
from config import DATABASE_PATH

logger = logging.getLogger(__name__)

@dataclass
class Indicator:
    """Data class for network indicators"""
    id: Optional[int] = None
    indicator: str = ""
    indicator_type: str = ""
    source: str = ""
    first_seen: str = ""
    last_seen: str = ""
    risk_score: float = 0.0
    severity: str = "low"
    confidence: float = 0.0
    priority: int = 0
    enrichment_data: str = "{}"  # JSON string
    notes: str = ""
    status: str = "new"  # new, analyzed, investigating, resolved
    created_at: str = ""
    updated_at: str = ""

@dataclass
class EnrichmentResult:
    """Data class for OSINT enrichment results"""
    id: Optional[int] = None
    indicator_id: int = 0
    source: str = ""
    reputation_score: float = 0.0
    threat_categories: str = "[]"  # JSON array
    malicious: bool = False
    abuse_confidence: float = 0.0
    total_reports: int = 0
    country_code: str = ""
    isp: str = ""
    domain_info: str = "{}"  # JSON object
    raw_response: str = "{}"  # JSON object
    queried_at: str = ""

@dataclass
class Alert:
    """Data class for security alerts"""
    id: Optional[int] = None
    indicator_id: int = 0
    alert_type: str = ""
    severity: str = ""
    title: str = ""
    description: str = ""
    triggered_at: str = ""
    acknowledged: bool = False
    acknowledged_by: str = ""
    acknowledged_at: str = ""


class Database:
    """Database manager for ThreatScope"""
    
    def __init__(self, db_path: str = str(DATABASE_PATH)):
        self.db_path = db_path
        self.connection = None
        self.init_database()
    
    def get_connection(self):
        """Get database connection"""
        if self.connection is None:
            self.connection = sqlite3.connect(self.db_path)
            self.connection.row_factory = sqlite3.Row
        return self.connection
    
    def init_database(self):
        """Initialize database schema"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # Indicators table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS indicators (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator TEXT UNIQUE NOT NULL,
                indicator_type TEXT NOT NULL,
                source TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                risk_score REAL DEFAULT 0.0,
                severity TEXT DEFAULT 'low',
                confidence REAL DEFAULT 0.0,
                priority INTEGER DEFAULT 0,
                enrichment_data TEXT DEFAULT '{}',
                notes TEXT DEFAULT '',
                status TEXT DEFAULT 'new',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        
        # Enrichment results table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS enrichment_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator_id INTEGER NOT NULL,
                source TEXT NOT NULL,
                reputation_score REAL DEFAULT 0.0,
                threat_categories TEXT DEFAULT '[]',
                malicious INTEGER DEFAULT 0,
                abuse_confidence REAL DEFAULT 0.0,
                total_reports INTEGER DEFAULT 0,
                country_code TEXT DEFAULT '',
                isp TEXT DEFAULT '',
                domain_info TEXT DEFAULT '{}',
                raw_response TEXT DEFAULT '{}',
                queried_at TEXT NOT NULL,
                FOREIGN KEY (indicator_id) REFERENCES indicators(id),
                UNIQUE(indicator_id, source)
            )
        """)
        
        # Alerts table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator_id INTEGER NOT NULL,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                triggered_at TEXT NOT NULL,
                acknowledged INTEGER DEFAULT 0,
                acknowledged_by TEXT DEFAULT '',
                acknowledged_at TEXT DEFAULT '',
                FOREIGN KEY (indicator_id) REFERENCES indicators(id)
            )
        """)
        
        # Indexes for performance
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_indicator ON indicators(indicator)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_severity ON indicators(severity)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_risk_score ON indicators(risk_score DESC)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_status ON indicators(status)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_enrichment_indicator ON enrichment_results(indicator_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_indicator ON alerts(indicator_id)")
        
        conn.commit()
        logger.info("Database initialized successfully")
    
    def insert_indicator(self, indicator: Indicator) -> int:
        """Insert or update an indicator"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        now = datetime.utcnow().isoformat()
        
        try:
            cursor.execute("""
                INSERT INTO indicators (
                    indicator, indicator_type, source, first_seen, last_seen,
                    risk_score, severity, confidence, priority, enrichment_data,
                    notes, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(indicator) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    risk_score = excluded.risk_score,
                    severity = excluded.severity,
                    confidence = excluded.confidence,
                    priority = excluded.priority,
                    enrichment_data = excluded.enrichment_data,
                    notes = excluded.notes,
                    status = excluded.status,
                    updated_at = excluded.updated_at
            """, (
                indicator.indicator, indicator.indicator_type, indicator.source,
                indicator.first_seen or now, indicator.last_seen or now,
                indicator.risk_score, indicator.severity, indicator.confidence,
                indicator.priority, indicator.enrichment_data, indicator.notes,
                indicator.status, indicator.created_at or now, now
            ))
            
            conn.commit()
            return cursor.lastrowid if cursor.lastrowid else self.get_indicator_id(indicator.indicator)
        
        except sqlite3.Error as e:
            logger.error(f"Error inserting indicator: {e}")
            conn.rollback()
            return -1
    
    def insert_enrichment(self, enrichment: EnrichmentResult) -> int:
        """Insert or update enrichment result"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                INSERT INTO enrichment_results (
                    indicator_id, source, reputation_score, threat_categories,
                    malicious, abuse_confidence, total_reports, country_code,
                    isp, domain_info, raw_response, queried_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(indicator_id, source) DO UPDATE SET
                    reputation_score = excluded.reputation_score,
                    threat_categories = excluded.threat_categories,
                    malicious = excluded.malicious,
                    abuse_confidence = excluded.abuse_confidence,
                    total_reports = excluded.total_reports,
                    country_code = excluded.country_code,
                    isp = excluded.isp,
                    domain_info = excluded.domain_info,
                    raw_response = excluded.raw_response,
                    queried_at = excluded.queried_at
            """, (
                enrichment.indicator_id, enrichment.source,
                enrichment.reputation_score, enrichment.threat_categories,
                1 if enrichment.malicious else 0, enrichment.abuse_confidence,
                enrichment.total_reports, enrichment.country_code,
                enrichment.isp, enrichment.domain_info,
                enrichment.raw_response, enrichment.queried_at
            ))
            
            conn.commit()
            return cursor.lastrowid
        
        except sqlite3.Error as e:
            logger.error(f"Error inserting enrichment: {e}")
            conn.rollback()
            return -1
    
    def insert_alert(self, alert: Alert) -> int:
        """Insert a new alert"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                INSERT INTO alerts (
                    indicator_id, alert_type, severity, title, description, triggered_at
                ) VALUES (?, ?, ?, ?, ?, ?)
            """, (
                alert.indicator_id, alert.alert_type, alert.severity,
                alert.title, alert.description, alert.triggered_at
            ))
            
            conn.commit()
            return cursor.lastrowid
        
        except sqlite3.Error as e:
            logger.error(f"Error inserting alert: {e}")
            conn.rollback()
            return -1
    
    def get_indicator_id(self, indicator: str) -> Optional[int]:
        """Get indicator ID by value"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT id FROM indicators WHERE indicator = ?", (indicator,))
        result = cursor.fetchone()
        return result[0] if result else None
    
    def get_indicator(self, indicator_id: int) -> Optional[Dict]:
        """Get indicator by ID"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT * FROM indicators WHERE id = ?", (indicator_id,))
        result = cursor.fetchone()
        return dict(result) if result else None
    
    def get_all_indicators(self, limit: int = 1000, offset: int = 0) -> List[Dict]:
        """Get all indicators with pagination"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM indicators 
            ORDER BY risk_score DESC, last_seen DESC
            LIMIT ? OFFSET ?
        """, (limit, offset))
        
        return [dict(row) for row in cursor.fetchall()]
    
    def get_indicators_by_severity(self, severity: str) -> List[Dict]:
        """Get indicators by severity level"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM indicators 
            WHERE severity = ?
            ORDER BY risk_score DESC
        """, (severity,))
        
        return [dict(row) for row in cursor.fetchall()]
    
    def get_enrichments(self, indicator_id: int) -> List[Dict]:
        """Get all enrichment results for an indicator"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM enrichment_results 
            WHERE indicator_id = ?
            ORDER BY queried_at DESC
        """, (indicator_id,))
        
        return [dict(row) for row in cursor.fetchall()]
    
    def get_alerts(self, acknowledged: Optional[bool] = None) -> List[Dict]:
        """Get alerts, optionally filtered by acknowledgment status"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        if acknowledged is None:
            cursor.execute("SELECT * FROM alerts ORDER BY triggered_at DESC")
        else:
            cursor.execute("""
                SELECT * FROM alerts 
                WHERE acknowledged = ?
                ORDER BY triggered_at DESC
            """, (1 if acknowledged else 0,))
        
        return [dict(row) for row in cursor.fetchall()]
    
    def acknowledge_alert(self, alert_id: int, acknowledged_by: str) -> bool:
        """Mark an alert as acknowledged"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                UPDATE alerts 
                SET acknowledged = 1, acknowledged_by = ?, acknowledged_at = ?
                WHERE id = ?
            """, (acknowledged_by, datetime.utcnow().isoformat(), alert_id))
            
            conn.commit()
            return True
        
        except sqlite3.Error as e:
            logger.error(f"Error acknowledging alert: {e}")
            conn.rollback()
            return False
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get database statistics"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        stats = {}
        
        # Total indicators
        cursor.execute("SELECT COUNT(*) FROM indicators")
        stats['total_indicators'] = cursor.fetchone()[0]
        
        # By severity
        for severity in ['low', 'medium', 'high', 'critical']:
            cursor.execute("SELECT COUNT(*) FROM indicators WHERE severity = ?", (severity,))
            stats[f'{severity}_severity'] = cursor.fetchone()[0]
        
        # Total alerts
        cursor.execute("SELECT COUNT(*) FROM alerts")
        stats['total_alerts'] = cursor.fetchone()[0]
        
        # Unacknowledged alerts
        cursor.execute("SELECT COUNT(*) FROM alerts WHERE acknowledged = 0")
        stats['unacknowledged_alerts'] = cursor.fetchone()[0]
        
        # Average risk score
        cursor.execute("SELECT AVG(risk_score) FROM indicators")
        stats['avg_risk_score'] = round(cursor.fetchone()[0] or 0, 2)
        
        return stats
    
    def close(self):
        """Close database connection"""
        if self.connection:
            self.connection.close()
            self.connection = None


# Utility functions
def create_sample_data():
    """Create sample indicators for testing"""
    db = Database()
    
    sample_indicators = [
        Indicator(
            indicator="192.168.1.100",
            indicator_type="ipv4",
            source="sample_pcap",
            first_seen=datetime.utcnow().isoformat(),
            last_seen=datetime.utcnow().isoformat(),
            status="new"
        ),
        Indicator(
            indicator="malicious-domain.com",
            indicator_type="domain",
            source="sample_log",
            first_seen=datetime.utcnow().isoformat(),
            last_seen=datetime.utcnow().isoformat(),
            status="new"
        ),
    ]
    
    for indicator in sample_indicators:
        indicator_id = db.insert_indicator(indicator)
        logger.info(f"Created sample indicator: {indicator.indicator} (ID: {indicator_id})")
    
    db.close()


if __name__ == "__main__":
    # Test database operations
    logging.basicConfig(level=logging.INFO)
    
    db = Database()
    print("Database initialized")
    
    # Create sample data
    create_sample_data()
    
    # Get statistics
    stats = db.get_statistics()
    print("\nDatabase Statistics:")
    for key, value in stats.items():
        print(f"  {key}: {value}")
    
    db.close()
