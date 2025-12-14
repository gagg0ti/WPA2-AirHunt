#!/usr/bin/env python3
"""
Handshake validation functionality for WPA2 Handshake Processing Server
"""

import subprocess
import logging
from pathlib import Path

logger = logging.getLogger(__name__)


class HandshakeValidator:
    """Validate handshake files"""
    
    def validate(self, cap_file: Path) -> bool:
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
                    hc22000_file.unlink()  # Clean up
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


