#!/usr/bin/env python3
"""
File monitoring functionality for WPA2 Handshake Processing Server
"""

import time
import logging
from pathlib import Path
from typing import List

logger = logging.getLogger(__name__)


class FileMonitor:
    """Monitor directory for new files"""
    
    def __init__(self, watch_dir: str, config):
        self.watch_dir = Path(watch_dir)
        self.watch_dir.mkdir(parents=True, exist_ok=True)
        self.config = config
        self.processed_files = set()
        self.poll_interval = config.get('monitoring.poll_interval', 5)
        self.file_complete_check = config.get('monitoring.file_complete_check', 2)
    
    def get_new_files(self) -> List[Path]:
        """Get new .cap files in watch directory"""
        new_files = []
        
        # Find all .cap files
        cap_files = list(self.watch_dir.glob('*.cap'))
        
        for cap_file in cap_files:
            # Skip if already processed
            if str(cap_file) in self.processed_files:
                continue
            
            # Check if file is complete (not being written)
            if self._is_file_complete(cap_file):
                new_files.append(cap_file)
                self.processed_files.add(str(cap_file))
                logger.info(f"New file detected: {cap_file.name}")
        
        return new_files
    
    def _is_file_complete(self, file_path: Path) -> bool:
        """Check if file is complete (not being written)"""
        try:
            # Check if file size is stable
            size1 = file_path.stat().st_size
            time.sleep(self.file_complete_check)
            size2 = file_path.stat().st_size
            
            return size1 == size2 and size1 > 0
        except Exception as e:
            logger.error(f"Error checking file completeness: {e}")
            return False


