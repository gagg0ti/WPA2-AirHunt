#!/usr/bin/env python3
"""CSV metadata logger"""

import csv
import threading
import logging
from pathlib import Path
from datetime import datetime

logger = logging.getLogger(__name__)


class CSVLogger:
    """CSV metadata logger"""
    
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
                'geo_source', 'geo_accuracy', 'uploaded', 'upload_status', 'status'
            ]
            with open(self.csv_file, 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(headers)
    
    def log_capture(self, **kwargs):
        """Log capture to CSV"""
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
                    kwargs.get('status', '')
                ]
                
                with open(self.csv_file, 'a', newline='') as f:
                    writer = csv.writer(f)
                    writer.writerow(row)
                
                logger.info(f"Logged capture: {kwargs.get('ssid')} ({kwargs.get('bssid')})")
                
            except Exception as e:
                logger.error(f"Failed to log to CSV: {e}")
    
    def get_captured_bssids(self) -> set:
        """Get set of already captured BSSIDs"""
        captured = set()
        if self.csv_file.exists():
            try:
                with open(self.csv_file, 'r') as f:
                    reader = csv.DictReader(f)
                    for row in reader:
                        if row.get('valid_handshake') == 'True':
                            captured.add(row.get('bssid', ''))
            except Exception as e:
                logger.error(f"Error reading CSV: {e}")
        return captured


