#!/usr/bin/env python3
"""
CSV metadata management functionality for WPA2 Handshake Processing Server
"""

import csv
import threading
import logging
from pathlib import Path
from datetime import datetime
from typing import List, Dict

logger = logging.getLogger(__name__)


class CSVManager:
    """CSV metadata manager"""
    
    def __init__(self, csv_file: str):
        self.csv_file = Path(csv_file)
        self.csv_file.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._initialize_csv()
    
    def _initialize_csv(self):
        """Initialize CSV file with headers"""
        if not self.csv_file.exists():
            headers = [
                'timestamp', 'ssid', 'bssid', 'channel', 'signal_dbm', 'client_mac',
                'capture_file', 'valid_handshake', 'latitude', 'longitude',
                'geo_source', 'geo_accuracy', 'uploaded', 'upload_status',
                'cracked', 'password', 'cracked_at', 'cracking_tool', 'wordlist_used', 'status'
            ]
            with open(self.csv_file, 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(headers)
    
    def get_all_entries(self) -> List[Dict[str, str]]:
        """Get all CSV entries"""
        entries = []
        if self.csv_file.exists():
            try:
                with open(self.csv_file, 'r') as f:
                    reader = csv.DictReader(f)
                    entries = list(reader)
            except Exception as e:
                logger.error(f"Error reading CSV: {e}")
        return entries
    
    def update_entry(self, capture_file: str, **kwargs):
        """Update CSV entry"""
        with self._lock:
            try:
                # Read all entries
                entries = self.get_all_entries()
                
                # Find and update entry
                updated = False
                for entry in entries:
                    if entry.get('capture_file', '').endswith(Path(capture_file).name):
                        # Update fields
                        for key, value in kwargs.items():
                            entry[key] = str(value)
                        updated = True
                        break
                
                # Write back
                if entries:
                    headers = list(entries[0].keys())
                    with open(self.csv_file, 'w', newline='') as f:
                        writer = csv.DictWriter(f, fieldnames=headers)
                        writer.writeheader()
                        writer.writerows(entries)
                    
                    if updated:
                        logger.info(f"Updated CSV entry for {capture_file}")
                    else:
                        logger.warning(f"Entry not found for {capture_file}")
                
            except Exception as e:
                logger.error(f"Error updating CSV: {e}")
    
    def add_entry(self, **kwargs):
        """Add new entry to CSV"""
        with self._lock:
            try:
                row = [
                    kwargs.get('timestamp', datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
                    kwargs.get('ssid', ''),
                    kwargs.get('bssid', ''),
                    kwargs.get('channel', ''),
                    kwargs.get('signal_dbm', ''),
                    kwargs.get('client_mac', ''),
                    kwargs.get('capture_file', ''),
                    kwargs.get('valid_handshake', False),
                    kwargs.get('latitude', ''),
                    kwargs.get('longitude', ''),
                    kwargs.get('geo_source', ''),
                    kwargs.get('geo_accuracy', ''),
                    kwargs.get('uploaded', False),
                    kwargs.get('upload_status', ''),
                    kwargs.get('cracked', False),
                    kwargs.get('password', ''),
                    kwargs.get('cracked_at', ''),
                    kwargs.get('cracking_tool', ''),
                    kwargs.get('wordlist_used', ''),
                    kwargs.get('status', '')
                ]
                
                with open(self.csv_file, 'a', newline='') as f:
                    writer = csv.writer(f)
                    writer.writerow(row)
                
                logger.info(f"Added CSV entry: {kwargs.get('capture_file', '')}")
                
            except Exception as e:
                logger.error(f"Error adding CSV entry: {e}")
    
    def is_processed(self, capture_file: str) -> bool:
        """Check if file is already processed"""
        entries = self.get_all_entries()
        filename = Path(capture_file).name
        for entry in entries:
            if entry.get('capture_file', '').endswith(filename):
                return True
        return False


