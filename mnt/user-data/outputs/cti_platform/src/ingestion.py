"""
OSINT CTI Platform - Data Ingestion Module
Handles normalization and validation of network indicators (IPs, domains)
"""

import csv
import re
import ipaddress
from typing import List, Dict, Set
from datetime import datetime
import hashlib


class IndicatorIngestion:
    """
    Ingests, validates, normalizes, and deduplicates network indicators
    from CSV files or raw lists.
    """
    
    def __init__(self):
        self.seen_indicators: Set[str] = set()
        self.valid_indicators: List[Dict] = []
        self.invalid_indicators: List[Dict] = []
        
    def validate_ip(self, ip: str) -> bool:
        """Validate IPv4 or IPv6 address"""
        try:
            ipaddress.ip_address(ip.strip())
            return True
        except ValueError:
            return False
    
    def validate_domain(self, domain: str) -> bool:
        """Validate domain name format"""
        domain = domain.strip().lower()
        # Basic domain regex pattern
        pattern = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
        return bool(re.match(pattern, domain)) and len(domain) <= 253
    
    def normalize_indicator(self, indicator: str, indicator_type: str) -> str:
        """Normalize indicator format"""
        indicator = indicator.strip()
        
        if indicator_type == 'domain':
            return indicator.lower()
        elif indicator_type == 'ip':
            return str(ipaddress.ip_address(indicator))
        
        return indicator
    
    def detect_indicator_type(self, indicator: str) -> str:
        """Auto-detect indicator type"""
        if self.validate_ip(indicator):
            return 'ip'
        elif self.validate_domain(indicator):
            return 'domain'
        return 'unknown'
    
    def generate_indicator_id(self, indicator: str, indicator_type: str) -> str:
        """Generate unique ID for indicator"""
        data = f"{indicator_type}:{indicator}".encode()
        return hashlib.sha256(data).hexdigest()[:16]
    
    def ingest_from_csv(self, csv_path: str, indicator_column: str = 'indicator',
                       type_column: str = None) -> Dict:
        """
        Ingest indicators from CSV file
        
        Args:
            csv_path: Path to CSV file
            indicator_column: Column name containing indicators
            type_column: Optional column specifying indicator type
            
        Returns:
            Dictionary with ingestion statistics
        """
        stats = {
            'total_read': 0,
            'valid': 0,
            'invalid': 0,
            'duplicates': 0,
            'ips': 0,
            'domains': 0
        }
        
        try:
            with open(csv_path, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                
                for row in reader:
                    stats['total_read'] += 1
                    
                    if indicator_column not in row:
                        continue
                    
                    raw_indicator = row[indicator_column]
                    
                    # Detect or use provided type
                    if type_column and type_column in row:
                        indicator_type = row[type_column].lower()
                    else:
                        indicator_type = self.detect_indicator_type(raw_indicator)
                    
                    # Validate
                    is_valid = False
                    if indicator_type == 'ip':
                        is_valid = self.validate_ip(raw_indicator)
                    elif indicator_type == 'domain':
                        is_valid = self.validate_domain(raw_indicator)
                    
                    if not is_valid:
                        self.invalid_indicators.append({
                            'indicator': raw_indicator,
                            'reason': 'Invalid format',
                            'type': indicator_type
                        })
                        stats['invalid'] += 1
                        continue
                    
                    # Normalize
                    normalized = self.normalize_indicator(raw_indicator, indicator_type)
                    
                    # Deduplicate
                    if normalized in self.seen_indicators:
                        stats['duplicates'] += 1
                        continue
                    
                    self.seen_indicators.add(normalized)
                    
                    # Create indicator record
                    indicator_record = {
                        'id': self.generate_indicator_id(normalized, indicator_type),
                        'indicator': normalized,
                        'type': indicator_type,
                        'first_seen': datetime.utcnow().isoformat(),
                        'source': 'csv_ingestion',
                        'metadata': {k: v for k, v in row.items() if k != indicator_column}
                    }
                    
                    self.valid_indicators.append(indicator_record)
                    stats['valid'] += 1
                    
                    if indicator_type == 'ip':
                        stats['ips'] += 1
                    elif indicator_type == 'domain':
                        stats['domains'] += 1
        
        except Exception as e:
            stats['error'] = str(e)
        
        return stats
    
    def ingest_from_list(self, indicators: List[str]) -> Dict:
        """
        Ingest indicators from a Python list
        
        Args:
            indicators: List of indicator strings
            
        Returns:
            Dictionary with ingestion statistics
        """
        stats = {
            'total_read': len(indicators),
            'valid': 0,
            'invalid': 0,
            'duplicates': 0,
            'ips': 0,
            'domains': 0
        }
        
        for raw_indicator in indicators:
            indicator_type = self.detect_indicator_type(raw_indicator)
            
            # Validate
            is_valid = False
            if indicator_type == 'ip':
                is_valid = self.validate_ip(raw_indicator)
            elif indicator_type == 'domain':
                is_valid = self.validate_domain(raw_indicator)
            
            if not is_valid:
                self.invalid_indicators.append({
                    'indicator': raw_indicator,
                    'reason': 'Invalid format',
                    'type': indicator_type
                })
                stats['invalid'] += 1
                continue
            
            # Normalize
            normalized = self.normalize_indicator(raw_indicator, indicator_type)
            
            # Deduplicate
            if normalized in self.seen_indicators:
                stats['duplicates'] += 1
                continue
            
            self.seen_indicators.add(normalized)
            
            # Create indicator record
            indicator_record = {
                'id': self.generate_indicator_id(normalized, indicator_type),
                'indicator': normalized,
                'type': indicator_type,
                'first_seen': datetime.utcnow().isoformat(),
                'source': 'list_ingestion',
                'metadata': {}
            }
            
            self.valid_indicators.append(indicator_record)
            stats['valid'] += 1
            
            if indicator_type == 'ip':
                stats['ips'] += 1
            elif indicator_type == 'domain':
                stats['domains'] += 1
        
        return stats
    
    def get_valid_indicators(self) -> List[Dict]:
        """Return all valid indicators"""
        return self.valid_indicators
    
    def get_invalid_indicators(self) -> List[Dict]:
        """Return all invalid indicators"""
        return self.invalid_indicators
    
    def reset(self):
        """Reset ingestion state"""
        self.seen_indicators.clear()
        self.valid_indicators.clear()
        self.invalid_indicators.clear()


# Example usage
if __name__ == "__main__":
    ingestion = IndicatorIngestion()
    
    # Test with sample indicators
    test_indicators = [
        "8.8.8.8",
        "malicious-site.com",
        "192.168.1.1",
        "example.org",
        "invalid..domain",
        "8.8.8.8",  # Duplicate
    ]
    
    stats = ingestion.ingest_from_list(test_indicators)
    print("Ingestion Statistics:", stats)
    print(f"\nValid Indicators: {len(ingestion.get_valid_indicators())}")
    print(f"Invalid Indicators: {len(ingestion.get_invalid_indicators())}")
