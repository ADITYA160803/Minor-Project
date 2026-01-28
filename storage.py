"""
OSINT CTI Platform - Storage Module
Handles persistent storage using SQLite database
"""

import sqlite3
import json
from typing import Dict, List, Optional
from datetime import datetime
import os


class CTIStorage:
    """
    Manages persistent storage of indicators, enrichment, and analysis results
    """
    
    def __init__(self, db_path: str = 'cti_platform.db'):
        """
        Initialize storage
        
        Args:
            db_path: Path to SQLite database file
        """
        self.db_path = db_path
        self.conn = None
        self.cursor = None
        self._initialize_database()
    
    def _initialize_database(self):
        """Create database schema"""
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.cursor = self.conn.cursor()
        
        # Indicators table
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS indicators (
                id TEXT PRIMARY KEY,
                indicator TEXT NOT NULL UNIQUE,
                type TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_updated TEXT NOT NULL,
                source TEXT,
                metadata TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Enrichment results table
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS enrichment_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator_id TEXT NOT NULL,
                source TEXT NOT NULL,
                success INTEGER NOT NULL,
                data TEXT,
                error TEXT,
                timestamp TEXT NOT NULL,
                FOREIGN KEY (indicator_id) REFERENCES indicators (id)
            )
        ''')
        
        # Correlation results table
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS correlation_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator_id TEXT NOT NULL,
                sources_checked INTEGER,
                sources_with_data INTEGER,
                threat_signals TEXT,
                geolocation TEXT,
                malware_families TEXT,
                threat_categories TEXT,
                confidence_indicators TEXT,
                summary TEXT,
                timestamp TEXT NOT NULL,
                FOREIGN KEY (indicator_id) REFERENCES indicators (id)
            )
        ''')
        
        # Scoring results table
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS scoring_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator_id TEXT NOT NULL,
                risk_score REAL,
                severity_score REAL,
                confidence_score REAL,
                priority_score REAL,
                risk_level TEXT,
                severity_level TEXT,
                confidence_level TEXT,
                priority_level TEXT,
                score_breakdown TEXT,
                recommended_action TEXT,
                timestamp TEXT NOT NULL,
                FOREIGN KEY (indicator_id) REFERENCES indicators (id)
            )
        ''')
        
        # Analyst actions table
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS analyst_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator_id TEXT NOT NULL,
                action_type TEXT NOT NULL,
                notes TEXT,
                analyst_name TEXT,
                timestamp TEXT NOT NULL,
                FOREIGN KEY (indicator_id) REFERENCES indicators (id)
            )
        ''')
        
        # Create indexes
        self.cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_indicator 
            ON indicators(indicator)
        ''')
        
        self.cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_indicator_type 
            ON indicators(type)
        ''')
        
        self.cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_enrichment_indicator 
            ON enrichment_results(indicator_id)
        ''')
        
        self.cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_scoring_risk 
            ON scoring_results(risk_level, priority_score)
        ''')
        
        self.conn.commit()
    
    def store_indicator(self, indicator_data: Dict) -> bool:
        """Store or update an indicator"""
        try:
            self.cursor.execute('''
                INSERT OR REPLACE INTO indicators 
                (id, indicator, type, first_seen, last_updated, source, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                indicator_data['id'],
                indicator_data['indicator'],
                indicator_data['type'],
                indicator_data.get('first_seen', datetime.utcnow().isoformat()),
                datetime.utcnow().isoformat(),
                indicator_data.get('source', 'unknown'),
                json.dumps(indicator_data.get('metadata', {}))
            ))
            self.conn.commit()
            return True
        except Exception as e:
            print(f"Error storing indicator: {e}")
            return False
    
    def store_enrichment(self, indicator_id: str, enrichment_data: Dict) -> bool:
        """Store enrichment results"""
        try:
            for source_result in enrichment_data.get('sources', []):
                self.cursor.execute('''
                    INSERT INTO enrichment_results 
                    (indicator_id, source, success, data, error, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?)
                ''', (
                    indicator_id,
                    source_result['source'],
                    1 if source_result['success'] else 0,
                    json.dumps(source_result.get('data', {})),
                    source_result.get('error'),
                    source_result['timestamp']
                ))
            self.conn.commit()
            return True
        except Exception as e:
            print(f"Error storing enrichment: {e}")
            return False
    
    def store_correlation(self, indicator_id: str, correlation_data: Dict) -> bool:
        """Store correlation results"""
        try:
            self.cursor.execute('''
                INSERT INTO correlation_results 
                (indicator_id, sources_checked, sources_with_data, threat_signals,
                 geolocation, malware_families, threat_categories, 
                 confidence_indicators, summary, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                indicator_id,
                correlation_data.get('sources_checked', 0),
                correlation_data.get('sources_with_data', 0),
                json.dumps(correlation_data.get('threat_signals', [])),
                json.dumps(correlation_data.get('geolocation', {})),
                json.dumps(correlation_data.get('malware_families', [])),
                json.dumps(correlation_data.get('threat_categories', [])),
                json.dumps(correlation_data.get('confidence_indicators', {})),
                json.dumps(correlation_data.get('summary', {})),
                correlation_data.get('correlation_timestamp', datetime.utcnow().isoformat())
            ))
            self.conn.commit()
            return True
        except Exception as e:
            print(f"Error storing correlation: {e}")
            return False
    
    def store_scoring(self, indicator_id: str, scoring_data: Dict) -> bool:
        """Store scoring results"""
        try:
            self.cursor.execute('''
                INSERT INTO scoring_results 
                (indicator_id, risk_score, severity_score, confidence_score, 
                 priority_score, risk_level, severity_level, confidence_level,
                 priority_level, score_breakdown, recommended_action, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                indicator_id,
                scoring_data.get('risk_score', 0),
                scoring_data.get('severity_score', 0),
                scoring_data.get('confidence_score', 0),
                scoring_data.get('priority_score', 0),
                scoring_data.get('risk_level', 'unknown'),
                scoring_data.get('severity_level', 'unknown'),
                scoring_data.get('confidence_level', 'unknown'),
                scoring_data.get('priority_level', 'unknown'),
                json.dumps(scoring_data.get('score_breakdown', {})),
                scoring_data.get('recommended_action', 'monitor'),
                scoring_data.get('scoring_timestamp', datetime.utcnow().isoformat())
            ))
            self.conn.commit()
            return True
        except Exception as e:
            print(f"Error storing scoring: {e}")
            return False
    
    def log_analyst_action(self, indicator_id: str, action_type: str, 
                          notes: str = None, analyst_name: str = None) -> bool:
        """Log analyst action"""
        try:
            self.cursor.execute('''
                INSERT INTO analyst_actions 
                (indicator_id, action_type, notes, analyst_name, timestamp)
                VALUES (?, ?, ?, ?, ?)
            ''', (
                indicator_id,
                action_type,
                notes,
                analyst_name,
                datetime.utcnow().isoformat()
            ))
            self.conn.commit()
            return True
        except Exception as e:
            print(f"Error logging action: {e}")
            return False
    
    def get_indicator_full_profile(self, indicator: str) -> Optional[Dict]:
        """Get complete profile for an indicator"""
        try:
            # Get indicator
            self.cursor.execute('''
                SELECT * FROM indicators WHERE indicator = ?
            ''', (indicator,))
            
            indicator_row = self.cursor.fetchone()
            if not indicator_row:
                return None
            
            indicator_data = dict(indicator_row)
            indicator_id = indicator_data['id']
            
            # Get latest enrichment
            self.cursor.execute('''
                SELECT * FROM enrichment_results 
                WHERE indicator_id = ?
                ORDER BY timestamp DESC
            ''', (indicator_id,))
            
            enrichment_rows = self.cursor.fetchall()
            indicator_data['enrichment'] = [dict(row) for row in enrichment_rows]
            
            # Get latest correlation
            self.cursor.execute('''
                SELECT * FROM correlation_results 
                WHERE indicator_id = ?
                ORDER BY timestamp DESC LIMIT 1
            ''', (indicator_id,))
            
            correlation_row = self.cursor.fetchone()
            if correlation_row:
                indicator_data['correlation'] = dict(correlation_row)
            
            # Get latest scoring
            self.cursor.execute('''
                SELECT * FROM scoring_results 
                WHERE indicator_id = ?
                ORDER BY timestamp DESC LIMIT 1
            ''', (indicator_id,))
            
            scoring_row = self.cursor.fetchone()
            if scoring_row:
                indicator_data['scoring'] = dict(scoring_row)
            
            # Get analyst actions
            self.cursor.execute('''
                SELECT * FROM analyst_actions 
                WHERE indicator_id = ?
                ORDER BY timestamp DESC
            ''', (indicator_id,))
            
            action_rows = self.cursor.fetchall()
            indicator_data['actions'] = [dict(row) for row in action_rows]
            
            return indicator_data
        
        except Exception as e:
            print(f"Error getting indicator profile: {e}")
            return None
    
    def get_all_indicators_summary(self, limit: int = 100) -> List[Dict]:
        """Get summary of all indicators with latest scores"""
        try:
            self.cursor.execute('''
                SELECT 
                    i.id, i.indicator, i.type, i.last_updated,
                    s.risk_score, s.severity_score, s.priority_score,
                    s.risk_level, s.severity_level, s.priority_level,
                    s.recommended_action
                FROM indicators i
                LEFT JOIN (
                    SELECT indicator_id, risk_score, severity_score, priority_score,
                           risk_level, severity_level, priority_level, 
                           recommended_action, timestamp,
                           ROW_NUMBER() OVER (PARTITION BY indicator_id ORDER BY timestamp DESC) as rn
                    FROM scoring_results
                ) s ON i.id = s.indicator_id AND s.rn = 1
                ORDER BY s.priority_score DESC
                LIMIT ?
            ''', (limit,))
            
            rows = self.cursor.fetchall()
            return [dict(row) for row in rows]
        
        except Exception as e:
            print(f"Error getting indicators summary: {e}")
            return []
    
    def get_statistics(self) -> Dict:
        """Get database statistics"""
        try:
            stats = {}
            
            # Total indicators
            self.cursor.execute('SELECT COUNT(*) as count FROM indicators')
            stats['total_indicators'] = self.cursor.fetchone()['count']
            
            # Indicators by type
            self.cursor.execute('''
                SELECT type, COUNT(*) as count 
                FROM indicators 
                GROUP BY type
            ''')
            stats['by_type'] = {row['type']: row['count'] for row in self.cursor.fetchall()}
            
            # Indicators by risk level
            self.cursor.execute('''
                SELECT s.risk_level, COUNT(DISTINCT s.indicator_id) as count
                FROM scoring_results s
                INNER JOIN (
                    SELECT indicator_id, MAX(timestamp) as max_timestamp
                    FROM scoring_results
                    GROUP BY indicator_id
                ) latest ON s.indicator_id = latest.indicator_id 
                    AND s.timestamp = latest.max_timestamp
                GROUP BY s.risk_level
            ''')
            stats['by_risk_level'] = {row['risk_level']: row['count'] 
                                     for row in self.cursor.fetchall()}
            
            return stats
        
        except Exception as e:
            print(f"Error getting statistics: {e}")
            return {}
    
    def close(self):
        """Close database connection"""
        if self.conn:
            self.conn.close()


# Example usage
if __name__ == "__main__":
    storage = CTIStorage(':memory:')  # Use in-memory database for testing
    
    # Test storing an indicator
    indicator = {
        'id': 'test123',
        'indicator': '8.8.8.8',
        'type': 'ip',
        'first_seen': datetime.utcnow().isoformat(),
        'source': 'test'
    }
    
    storage.store_indicator(indicator)
    
    # Get statistics
    stats = storage.get_statistics()
    print("Database Statistics:", stats)
    
    storage.close()
