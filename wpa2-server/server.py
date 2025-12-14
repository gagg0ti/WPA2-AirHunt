#!/usr/bin/env python3
"""
WPA2 Handshake Processing Server
Single script for monitoring and cracking handshake files
"""

import argparse
import time
import threading
import shutil
import logging
from pathlib import Path
from datetime import datetime

# Import all modules
from models import CrackingJob
from config import Config
from file_monitor import FileMonitor
from validator import HandshakeValidator
from cracker import PasswordCracker
from csv_manager import CSVManager

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def main():
    """Main function"""
    parser = argparse.ArgumentParser(description="WPA2 Handshake Processing Server")
    parser.add_argument('--config', default='server_config.yaml', help='Configuration file')
    args = parser.parse_args()
    
    # Load configuration
    config = Config(args.config)
    
    # Setup logging
    log_dir = Path(config.get('paths.logs_dir', './logs'))
    log_dir.mkdir(parents=True, exist_ok=True)
    
    log_file = config.get('logging.file_path', './logs/server.log')
    file_handler = logging.FileHandler(log_file)
    file_handler.setFormatter(logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s'))
    logger.addHandler(file_handler)
    
    if config.get('logging.console', True):
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(logging.Formatter('%(levelname)s - %(message)s'))
        logger.addHandler(console_handler)
    
    logger.info("Starting WPA2 Handshake Processing Server")
    
    # Create directories
    uploads_dir = Path(config.get('paths.uploads_dir', './uploads'))
    processed_dir = Path(config.get('paths.processed_dir', './processed'))
    cracked_dir = Path(config.get('paths.cracked_dir', './cracked'))
    wordlists_dir = Path(config.get('paths.wordlists_dir', './wordlists'))
    
    uploads_dir.mkdir(parents=True, exist_ok=True)
    processed_dir.mkdir(parents=True, exist_ok=True)
    cracked_dir.mkdir(parents=True, exist_ok=True)
    wordlists_dir.mkdir(parents=True, exist_ok=True)
    
    # Initialize components
    file_monitor = FileMonitor(str(uploads_dir), config)
    validator = HandshakeValidator()
    cracker = PasswordCracker(config)
    csv_manager = CSVManager(config.get('paths.metadata_file', './metadata.csv'))
    
    # Job queue
    job_queue = []
    job_lock = threading.Lock()
    
    try:
        while True:
            # Check for new files
            new_files = file_monitor.get_new_files()
            
            for cap_file in new_files:
                # Check if already processed
                if csv_manager.is_processed(str(cap_file)):
                    logger.info(f"Skipping {cap_file.name} - already processed")
                    continue
                
                # Validate handshake
                logger.info(f"Validating handshake: {cap_file.name}")
                if not validator.validate(cap_file):
                    logger.warning(f"Invalid handshake: {cap_file.name}")
                    # Move to processed
                    shutil.move(str(cap_file), str(processed_dir / cap_file.name))
                    csv_manager.add_entry(
                        capture_file=str(cap_file),
                        valid_handshake=False,
                        status='invalid'
                    )
                    continue
                
                logger.info(f"Valid handshake: {cap_file.name}")
                
                # Add to job queue
                job = CrackingJob(
                    file_path=cap_file,
                    status='queued',
                    wordlist_index=0
                )
                
                with job_lock:
                    job_queue.append(job)
                
                # Add to CSV if not exists
                if not csv_manager.is_processed(str(cap_file)):
                    csv_manager.add_entry(
                        capture_file=str(cap_file),
                        valid_handshake=True,
                        status='queued'
                    )
            
            # Process jobs
            with job_lock:
                active_jobs = [j for j in job_queue if j.status == 'running']
                queued_jobs = [j for j in job_queue if j.status == 'queued']
            
            # Start new jobs if under limit
            while len(active_jobs) < cracker.max_concurrent and queued_jobs:
                job = queued_jobs.pop(0)
                job.status = 'running'
                job.started_at = datetime.now()
                
                # Start cracking in thread
                threading.Thread(
                    target=_process_cracking_job,
                    args=(job, cracker, csv_manager, processed_dir, cracked_dir, config),
                    daemon=True
                ).start()
                
                active_jobs.append(job)
            
            # Wait before next check
            poll_interval = config.get('monitoring.poll_interval', 5)
            time.sleep(poll_interval)
            
    except KeyboardInterrupt:
        logger.info("Stopping server...")
    finally:
        logger.info("Server stopped")


def _process_cracking_job(job: CrackingJob, cracker: PasswordCracker, csv_manager: CSVManager,
                          processed_dir: Path, cracked_dir: Path, config: Config):
    """Process a cracking job"""
    try:
        logger.info(f"Starting cracking job: {job.file_path.name}")
        
        # Try wordlists
        for attempt in range(cracker.max_attempts):
            if job.wordlist_index >= len(cracker.wordlists):
                break
            
            success, password, wordlist_name = cracker.crack_password(job.file_path, job.wordlist_index)
            
            if success and password:
                # Password found!
                job.status = 'completed'
                job.completed_at = datetime.now()
                job.password = password
                
                # Save password
                password_file = cracked_dir / f"{job.file_path.stem}.txt"
                with open(password_file, 'w') as f:
                    f.write(f"SSID: {job.file_path.stem}\n")
                    f.write(f"Password: {password}\n")
                    f.write(f"Wordlist: {wordlist_name}\n")
                    f.write(f"Cracked at: {job.completed_at}\n")
                
                # Update CSV
                csv_manager.update_entry(
                    str(job.file_path),
                    cracked=True,
                    password=password,
                    cracked_at=job.completed_at.strftime("%Y-%m-%d %H:%M:%S"),
                    cracking_tool='hashcat',
                    wordlist_used=wordlist_name,
                    status='success'
                )
                
                logger.info(f"Password found for {job.file_path.name}: {password}")
                break
            else:
                # Try next wordlist
                job.wordlist_index += 1
        
        # Move to processed
        if job.status == 'completed':
            shutil.move(str(job.file_path), str(processed_dir / job.file_path.name))
        else:
            job.status = 'failed'
            job.completed_at = datetime.now()
            shutil.move(str(job.file_path), str(processed_dir / job.file_path.name))
            csv_manager.update_entry(
                str(job.file_path),
                cracked=False,
                status='failed'
            )
            logger.warning(f"Failed to crack password for {job.file_path.name}")
    
    except Exception as e:
        logger.error(f"Error processing job: {e}")
        job.status = 'failed'
        job.error = str(e)


if __name__ == '__main__':
    main()
