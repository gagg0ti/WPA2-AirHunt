#!/usr/bin/env python3
"""SFTP file uploader"""

import time
import threading
import logging
from pathlib import Path
from paramiko import SSHClient, AutoAddPolicy

logger = logging.getLogger(__name__)


class SFTPUploader:
    """SFTP file uploader"""
    
    def __init__(self, config):
        self.config = config
        self.ssh_client = None
        self.sftp_client = None
        self.connected = False
        self.upload_queue = []
        self.upload_thread = None
        self.running = False
    
    def start(self):
        """Start upload thread"""
        if not self.config.get('sftp.enabled', False):
            return
        
        self.running = True
        self.upload_thread = threading.Thread(target=self._upload_worker, daemon=True)
        self.upload_thread.start()
        logger.info("SFTP uploader started")
    
    def stop(self):
        """Stop upload thread"""
        self.running = False
        if self.upload_thread:
            self.upload_thread.join(timeout=5)
        self._disconnect()
    
    def queue_upload(self, file_path: Path):
        """Queue file for upload"""
        if self.config.get('sftp.enabled', False):
            self.upload_queue.append(file_path)
            logger.info(f"Queued file for upload: {file_path.name}")
    
    def _upload_worker(self):
        """Upload worker thread"""
        while self.running:
            try:
                if not self.connected:
                    self._connect()
                
                if self.connected and self.upload_queue:
                    file_path = self.upload_queue.pop(0)
                    self._upload_file(file_path)
                
                time.sleep(1)
                
            except Exception as e:
                logger.error(f"Upload worker error: {e}")
                time.sleep(self.config.get('sftp.retry_interval', 30))
    
    def _connect(self):
        """Connect to SFTP server"""
        try:
            self.ssh_client = SSHClient()
            if self.config.get('sftp.strict_host_key_checking', True):
                known_hosts = Path(self.config.get('sftp.known_hosts_file', '~/.ssh/known_hosts')).expanduser()
                if known_hosts.exists():
                    self.ssh_client.load_host_keys(str(known_hosts))
                self.ssh_client.set_missing_host_key_policy(AutoAddPolicy())
            else:
                self.ssh_client.set_missing_host_key_policy(AutoAddPolicy())
            
            key_file = Path(self.config.get('sftp.key_file', '~/.ssh/id_rsa')).expanduser()
            password = self.config.get('sftp.password', '')
            
            self.ssh_client.connect(
                hostname=self.config.get('sftp.host', ''),
                port=self.config.get('sftp.port', 22),
                username=self.config.get('sftp.username', ''),
                key_filename=str(key_file) if key_file.exists() else None,
                password=password if password else None,
                timeout=self.config.get('sftp.connection_timeout', 30)
            )
            
            self.sftp_client = self.ssh_client.open_sftp()
            self.connected = True
            logger.info("SFTP connection established")
            
        except Exception as e:
            logger.error(f"SFTP connection failed: {e}")
            self.connected = False
            time.sleep(self.config.get('sftp.retry_interval', 30))
    
    def _disconnect(self):
        """Disconnect from SFTP server"""
        if self.sftp_client:
            try:
                self.sftp_client.close()
            except:
                pass
            self.sftp_client = None
        
        if self.ssh_client:
            try:
                self.ssh_client.close()
            except:
                pass
            self.ssh_client = None
        
        self.connected = False
    
    def _upload_file(self, file_path: Path):
        """Upload file to SFTP server"""
        if not self.connected:
            return
        
        try:
            remote_dir = self.config.get('sftp.remote_dir', '/uploads/handshakes')
            
            # Create remote directory if it doesn't exist
            try:
                self.sftp_client.mkdir(remote_dir)
            except:
                pass  # Directory may already exist
            
            remote_path = f"{remote_dir}/{file_path.name}"
            self.sftp_client.put(str(file_path), remote_path)
            logger.info(f"Uploaded file: {file_path.name}")
            
        except Exception as e:
            logger.error(f"Upload failed: {e}")
            self.upload_queue.append(file_path)  # Requeue for retry
            self.connected = False


