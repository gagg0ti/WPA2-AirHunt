#!/usr/bin/env python3
"""Handshake capture manager using airodump-ng"""

import subprocess
import time
import logging
import os
import re
import signal
import platform
from pathlib import Path
from datetime import datetime
from typing import Optional

from models import NetworkInfo

logger = logging.getLogger(__name__)


class CaptureManager:
    """Handshake capture manager using airodump-ng"""
    
    def __init__(self, interface: str, config):
        self.interface = interface
        self.config = config
        self.captures_dir = Path(self.config.get('paths.captures_dir', './captures'))
        self.captures_dir.mkdir(parents=True, exist_ok=True)
        self.capture_process = None
    
    def start_capture(self, network: NetworkInfo) -> Optional[Path]:
        """
        Start capturing handshake for a network (non-blocking)
        Returns the capture file path that will be created
        """
        try:
            # Generate capture filename
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            sanitized_ssid = self._sanitize_filename(network.ssid) or "unknown_ssid"
            filename = f"{sanitized_ssid}_{network.bssid.replace(':', '')}_{timestamp}.cap"
            capture_file = self.captures_dir / filename
            
            # Start airodump-ng capture
            cmd = [
                "airodump-ng",
                "-c", str(network.channel),
                "-w", str(capture_file.with_suffix('')),
                "--bssid", network.bssid,
                self.interface
            ]
            
            # Create process with platform-specific settings
            popen_kwargs = {
                'stdout': subprocess.PIPE,
                'stderr': subprocess.PIPE
            }
            
            # On Unix-like systems, create a new process group
            if hasattr(os, 'setsid') and platform.system() != 'Windows':
                popen_kwargs['preexec_fn'] = os.setsid
            
            self.capture_process = subprocess.Popen(cmd, **popen_kwargs)
            logger.info(f"Started capture process for {network.ssid} (PID: {self.capture_process.pid})")
            
            return capture_file
            
        except Exception as e:
            logger.error(f"Failed to start capture: {e}")
            return None
    
    def stop_capture(self):
        """
        Stop the running capture process
        """
        if not self.capture_process:
            return
        
        try:
            # Terminate the process (or process group on Unix)
            if hasattr(os, 'killpg') and platform.system() != 'Windows':
                try:
                    os.killpg(os.getpgid(self.capture_process.pid), signal.SIGTERM)
                except:
                    self.capture_process.terminate()
            else:
                self.capture_process.terminate()
            
            # Wait for termination with timeout
            try:
                self.capture_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                logger.warning("Capture process did not terminate, forcing kill...")
                if hasattr(os, 'killpg') and platform.system() != 'Windows':
                    try:
                        os.killpg(os.getpgid(self.capture_process.pid), signal.SIGKILL)
                    except:
                        self.capture_process.kill()
                else:
                    self.capture_process.kill()
                try:
                    self.capture_process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
            
            # Give a moment for file to be written
            time.sleep(0.5)
            
            self.capture_process = None
            
        except Exception as e:
            logger.error(f"Failed to stop capture: {e}")
    
    def capture_handshake(self, network: NetworkInfo, client_mac: Optional[str] = None, 
                         capture_file: Optional[Path] = None) -> Optional[Path]:
        """
        Capture handshake for a network (legacy method - kept for compatibility)
        If capture_file is provided, it's from a previously started capture
        """
        if capture_file:
            # Find the actual capture file
            cap_file = capture_file.with_suffix('.cap')
            if not cap_file.exists():
                # airodump-ng may append -01, -02, etc.
                for i in range(1, 10):
                    test_file = capture_file.parent / f"{capture_file.stem}-0{i}.cap"
                    if test_file.exists():
                        cap_file = test_file
                        break
            
            if cap_file.exists() and cap_file.stat().st_size > 0:
                return cap_file
            
            return None
        
        # Legacy behavior - start and wait
        capture_file = self.start_capture(network)
        if not capture_file:
            return None
        
        timeout = self.config.get('capture.timeout', 60)  # Increased default
        time.sleep(timeout)
        self.stop_capture()
        
        return self.capture_handshake(network, client_mac, capture_file)

    @staticmethod
    def _sanitize_filename(name: str) -> str:
        """Return a filesystem-safe version of the given name."""
        if not name:
            return ""
        sanitized = re.sub(r'[\\\\/:*?"<>|]', '_', name)
        sanitized = sanitized.strip()
        return sanitized or ""
    
    def validate_handshake(self, cap_file: Path) -> bool:
        """Validate handshake using hcxpcapngtool"""
        try:
            # hcxpcapngtool creates output file automatically
            hc22000_file = cap_file.with_suffix('.hc22000')
            result = subprocess.run(
                ["hcxpcapngtool", "-o", str(hc22000_file), str(cap_file)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10
            )
            
            if result.returncode == 0 and hc22000_file.exists():
                # Check if file has content (handshake found)
                if hc22000_file.stat().st_size > 0:
                    hc22000_file.unlink()  # Clean up temporary file
                    return True
            
            # Clean up empty file if conversion failed
            if hc22000_file.exists():
                hc22000_file.unlink()
            return False
            
        except FileNotFoundError:
            logger.warning("hcxpcapngtool not found - skipping validation")
            return True  # Assume valid if validator not available
        except Exception as e:
            logger.error(f"Validation failed: {e}")
            return False


