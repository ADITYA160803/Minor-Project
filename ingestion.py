# ingestion.py
# Data ingestion module for ThreatScope

import csv
import re
import logging
from datetime import datetime
from typing import List, Dict, Set, Optional
from pathlib import Path
import ipaddress
from urllib.parse import urlparse
from database import Database, Indicator

logger = logging.getLogger(__name__)


class IndicatorExtractor:
    """Extract and normalize indicators from various sources"""
    
    # Regex patterns for indicator extraction
    IPV4_PATTERN = re.compile(
        r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    )
    
    DOMAIN_PATTERN = re.compile(
        r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
    )
    
    URL_PATTERN = re.compile(
        r'https?://(?:www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b(?:[-a-zA-Z0-9()@:%_\+.~#?&/=]*)'
    )
    
    MD5_PATTERN = re.compile(r'\b[a-fA-F0-9]{32}\b')
    SHA1_PATTERN = re.compile(r'\b[a-fA-F0-9]{40}\b')
    SHA256_PATTERN = re.compile(r'\b[a-fA-F0-9]{64}\b')
    
    # Private IP ranges (to exclude)
    PRIVATE_RANGES = [
        ipaddress.ip_network('10.0.0.0/8'),
        ipaddress.ip_network('172.16.0.0/12'),
        ipaddress.ip_network('192.168.0.0/16'),
        ipaddress.ip_network('127.0.0.0/8'),
        ipaddress.ip_network('169.254.0.0/16'),
    ]
    
    @staticmethod
    def is_private_ip(ip: str) -> bool:
        """Check if IP is in private range"""
        try:
            ip_obj = ipaddress.ip_address(ip)
            return any(ip_obj in network for network in IndicatorExtractor.PRIVATE_RANGES)
        except ValueError:
            return False
    
    @staticmethod
    def extract_ipv4(text: str, exclude_private: bool = True) -> Set[str]:
        """Extract IPv4 addresses from text"""
        ips = set(IndicatorExtractor.IPV4_PATTERN.findall(text))
        
        if exclude_private:
            ips = {ip for ip in ips if not IndicatorExtractor.is_private_ip(ip)}
        
        return ips
    
    @staticmethod
    def extract_domains(text: str) -> Set[str]:
        """Extract domain names from text"""
        domains = set(IndicatorExtractor.DOMAIN_PATTERN.findall(text))
        
        # Filter out obvious false positives
        valid_domains = set()
        for domain in domains:
            # Skip if it looks like a file extension or version number
            if '.' in domain and not domain.endswith(('.txt', '.log', '.exe', '.dll')):
                valid_domains.add(domain.lower())
        
        return valid_domains
    
    @staticmethod
    def extract_urls(text: str) -> Set[str]:
        """Extract URLs from text"""
        return set(IndicatorExtractor.URL_PATTERN.findall(text))
    
    @staticmethod
    def extract_hashes(text: str) -> Dict[str, Set[str]]:
        """Extract file hashes from text"""
        return {
            'md5': set(IndicatorExtractor.MD5_PATTERN.findall(text)),
            'sha1': set(IndicatorExtractor.SHA1_PATTERN.findall(text)),
            'sha256': set(IndicatorExtractor.SHA256_PATTERN.findall(text)),
        }
    
    @staticmethod
    def identify_indicator_type(indicator: str) -> str:
        """Identify the type of indicator"""
        # Check for IPv4
        if IndicatorExtractor.IPV4_PATTERN.fullmatch(indicator):
            return "ipv4"
        
        # Check for URL
        if indicator.startswith(('http://', 'https://')):
            return "url"
        
        # Check for hashes
        if len(indicator) == 32 and IndicatorExtractor.MD5_PATTERN.fullmatch(indicator):
            return "hash_md5"
        if len(indicator) == 40 and IndicatorExtractor.SHA1_PATTERN.fullmatch(indicator):
            return "hash_sha1"
        if len(indicator) == 64 and IndicatorExtractor.SHA256_PATTERN.fullmatch(indicator):
            return "hash_sha256"
        
        # Check for domain
        if IndicatorExtractor.DOMAIN_PATTERN.fullmatch(indicator):
            return "domain"
        
        return "unknown"


class CSVIngestion:
    """Ingest indicators from CSV files"""
    
    def __init__(self, db: Database):
        self.db = db
        self.extractor = IndicatorExtractor()
    
    def ingest_csv(self, csv_path: str, auto_extract: bool = False) -> Dict[str, int]:
        """
        Ingest indicators from CSV file
        
        Expected CSV format:
        - With headers: indicator, type, source, timestamp
        - Or: just a list of indicators (auto-detect type)
        
        Args:
            csv_path: Path to CSV file
            auto_extract: If True, extract indicators from each cell
        
        Returns:
            Dictionary with ingestion statistics
        """
        stats = {
            'total_rows': 0,
            'indicators_added': 0,
            'indicators_updated': 0,
            'errors': 0,
        }
        
        try:
            with open(csv_path, 'r', encoding='utf-8') as f:
                # Try to detect if file has headers
                sample = f.read(1024)
                f.seek(0)
                
                has_header = csv.Sniffer().has_header(sample)
                reader = csv.DictReader(f) if has_header else csv.reader(f)
                
                for row in reader:
                    stats['total_rows'] += 1
                    
                    try:
                        if isinstance(row, dict):
                            # CSV with headers
                            indicator_value = row.get('indicator', '').strip()
                            indicator_type = row.get('type', '').strip()
                            source = row.get('source', 'csv_import').strip()
                            timestamp = row.get('timestamp', datetime.utcnow().isoformat())
                        else:
                            # CSV without headers (assume first column is indicator)
                            indicator_value = row[0].strip()
                            indicator_type = ''
                            source = 'csv_import'
                            timestamp = datetime.utcnow().isoformat()
                        
                        if not indicator_value:
                            continue
                        
                        # Auto-detect type if not provided
                        if not indicator_type:
                            indicator_type = self.extractor.identify_indicator_type(indicator_value)
                        
                        # Create indicator object
                        indicator = Indicator(
                            indicator=indicator_value,
                            indicator_type=indicator_type,
                            source=source,
                            first_seen=timestamp,
                            last_seen=timestamp,
                            status='new',
                            created_at=datetime.utcnow().isoformat(),
                            updated_at=datetime.utcnow().isoformat()
                        )
                        
                        # Check if indicator already exists
                        existing_id = self.db.get_indicator_id(indicator_value)
                        
                        # Insert or update
                        result = self.db.insert_indicator(indicator)
                        
                        if result > 0:
                            if existing_id:
                                stats['indicators_updated'] += 1
                            else:
                                stats['indicators_added'] += 1
                    
                    except Exception as e:
                        logger.error(f"Error processing row: {e}")
                        stats['errors'] += 1
            
            logger.info(f"CSV ingestion completed: {stats}")
            return stats
        
        except FileNotFoundError:
            logger.error(f"CSV file not found: {csv_path}")
            stats['errors'] = -1
            return stats
        except Exception as e:
            logger.error(f"Error ingesting CSV: {e}")
            stats['errors'] = -1
            return stats
    
    def ingest_text_file(self, file_path: str, source: str = "text_import") -> Dict[str, int]:
        """
        Extract and ingest indicators from a text file (e.g., log file)
        
        Args:
            file_path: Path to text file
            source: Source identifier
        
        Returns:
            Dictionary with ingestion statistics
        """
        stats = {
            'ips_found': 0,
            'domains_found': 0,
            'urls_found': 0,
            'hashes_found': 0,
            'indicators_added': 0,
        }
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            # Extract indicators
            ips = self.extractor.extract_ipv4(content)
            domains = self.extractor.extract_domains(content)
            urls = self.extractor.extract_urls(content)
            hashes = self.extractor.extract_hashes(content)
            
            stats['ips_found'] = len(ips)
            stats['domains_found'] = len(domains)
            stats['urls_found'] = len(urls)
            stats['hashes_found'] = sum(len(h) for h in hashes.values())
            
            timestamp = datetime.utcnow().isoformat()
            
            # Insert IPs
            for ip in ips:
                indicator = Indicator(
                    indicator=ip,
                    indicator_type='ipv4',
                    source=source,
                    first_seen=timestamp,
                    last_seen=timestamp,
                    status='new'
                )
                if self.db.insert_indicator(indicator) > 0:
                    stats['indicators_added'] += 1
            
            # Insert domains
            for domain in domains:
                indicator = Indicator(
                    indicator=domain,
                    indicator_type='domain',
                    source=source,
                    first_seen=timestamp,
                    last_seen=timestamp,
                    status='new'
                )
                if self.db.insert_indicator(indicator) > 0:
                    stats['indicators_added'] += 1
            
            # Insert URLs
            for url in urls:
                indicator = Indicator(
                    indicator=url,
                    indicator_type='url',
                    source=source,
                    first_seen=timestamp,
                    last_seen=timestamp,
                    status='new'
                )
                if self.db.insert_indicator(indicator) > 0:
                    stats['indicators_added'] += 1
            
            # Insert hashes
            for hash_type, hash_set in hashes.items():
                for hash_value in hash_set:
                    indicator = Indicator(
                        indicator=hash_value,
                        indicator_type=f'hash_{hash_type}',
                        source=source,
                        first_seen=timestamp,
                        last_seen=timestamp,
                        status='new'
                    )
                    if self.db.insert_indicator(indicator) > 0:
                        stats['indicators_added'] += 1
            
            logger.info(f"Text file ingestion completed: {stats}")
            return stats
        
        except Exception as e:
            logger.error(f"Error ingesting text file: {e}")
            return stats


def create_sample_csv(output_path: str = "data/sample_indicators.csv"):
    """Create a sample CSV file for testing"""
    import csv
    
    sample_data = [
        ["indicator", "type", "source", "timestamp"],
        ["8.8.8.8", "ipv4", "sample_data", datetime.utcnow().isoformat()],
        ["1.1.1.1", "ipv4", "sample_data", datetime.utcnow().isoformat()],
        ["malicious-example.com", "domain", "sample_data", datetime.utcnow().isoformat()],
        ["google.com", "domain", "sample_data", datetime.utcnow().isoformat()],
        ["185.220.101.1", "ipv4", "sample_data", datetime.utcnow().isoformat()],
    ]
    
    Path(output_path).parent.mkdir(exist_ok=True)
    
    with open(output_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerows(sample_data)
    
    logger.info(f"Sample CSV created: {output_path}")
    return output_path


if __name__ == "__main__":
    # Test ingestion
    logging.basicConfig(level=logging.INFO)
    
    # Create sample CSV
    sample_csv_path = create_sample_csv()
    
    # Test ingestion
    db = Database()
    ingestor = CSVIngestion(db)
    
    stats = ingestor.ingest_csv(sample_csv_path)
    print("\nIngestion Statistics:")
    for key, value in stats.items():
        print(f"  {key}: {value}")
    
    # Test indicator extraction
    extractor = IndicatorExtractor()
    test_text = """
    Connection from 192.168.1.100 to malicious-domain.com
    Suspicious traffic detected from 185.220.101.1
    Download from http://example-malware.com/payload.exe
    Hash: 5d41402abc4b2a76b9719d911017c592
    """
    
    print("\nExtracted Indicators:")
    print(f"  IPs: {extractor.extract_ipv4(test_text)}")
    print(f"  Domains: {extractor.extract_domains(test_text)}")
    print(f"  URLs: {extractor.extract_urls(test_text)}")
    print(f"  Hashes: {extractor.extract_hashes(test_text)}")
    
    db.close()
