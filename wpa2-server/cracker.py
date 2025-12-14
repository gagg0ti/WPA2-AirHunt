#!/usr/bin/env python3
"""
Password cracking functionality for WPA2 Handshake Processing Server
"""

import subprocess
import threading
import logging
from pathlib import Path
from typing import Optional, Tuple

logger = logging.getLogger(__name__)


class PasswordCracker:
    """Password cracker using hashcat"""
    
    def __init__(self, config):
        self.config = config
        self.wordlists = config.get('cracking.wordlists', [])
        self.max_concurrent = config.get('cracking.max_concurrent_jobs', 2)
        self.job_timeout = config.get('cracking.job_timeout', 3600)
        self.max_attempts = config.get('cracking.max_attempts_per_file', 3)
        self.running_jobs = []
        self.job_lock = threading.Lock()
    
    def crack_password(self, cap_file: Path, wordlist_index: int = 0) -> Tuple[bool, Optional[str], Optional[str]]:
        """Crack password from handshake file using hashcat"""
        if wordlist_index >= len(self.wordlists):
            return False, None, "No more wordlists to try"
        
        wordlist = self.wordlists[wordlist_index]
        if not wordlist.get('enabled', True):
            return self.crack_password(cap_file, wordlist_index + 1)
        
        wordlist_path = Path(wordlist['path'])
        if not wordlist_path.exists():
            logger.warning(f"Wordlist not found: {wordlist_path}")
            return self.crack_password(cap_file, wordlist_index + 1)
        
        try:
            return self._crack_hashcat(cap_file, wordlist_path, wordlist['name'])
        except Exception as e:
            logger.error(f"Cracking failed: {e}")
            return False, None, str(e)
    
    def _crack_hashcat(self, cap_file: Path, wordlist_path: Path, wordlist_name: str) -> Tuple[bool, Optional[str], Optional[str]]:
        """Crack using hashcat"""
        hc22000_file = None
        output_file = None
        
        try:
            # Convert .cap/.pcap to .hc22000 format using hcxpcapngtool
            hc22000_file = cap_file.with_suffix('.hc22000')
            logger.info(f"Converting {cap_file.name} to hc22000 format...")
            
            result = subprocess.run(
                ["hcxpcapngtool", "-o", str(hc22000_file), str(cap_file)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10
            )
            
            # Log conversion output for debugging
            if result.stdout:
                logger.debug(f"hcxpcapngtool stdout: {result.stdout.decode('utf-8', errors='ignore')}")
            if result.stderr:
                logger.debug(f"hcxpcapngtool stderr: {result.stderr.decode('utf-8', errors='ignore')}")
            
            if result.returncode != 0:
                error_msg = result.stderr.decode('utf-8', errors='ignore') if result.stderr else "Unknown error"
                logger.error(f"Conversion failed (return code {result.returncode}): {error_msg}")
                return False, None, f"Failed to convert cap to hc22000: {error_msg}"
            
            if not hc22000_file.exists():
                logger.error("hc22000 file was not created")
                return False, None, "Failed to convert cap to hc22000: output file not created"
            
            # Check if conversion produced a valid file with handshake
            file_size = hc22000_file.stat().st_size
            if file_size == 0:
                logger.warning("hc22000 file is empty - no valid handshake found")
                hc22000_file.unlink()
                return False, None, "No valid handshake found in capture"
            
            logger.info(f"Conversion successful: hc22000 file size {file_size} bytes")
            
            # Verify file contains valid hash data (should start with WPA*)
            try:
                with open(hc22000_file, 'r') as f:
                    first_line = f.readline().strip()
                    if not first_line.startswith('WPA*'):
                        logger.warning(f"hc22000 file format may be invalid: {first_line[:50]}")
            except Exception as e:
                logger.warning(f"Could not verify hc22000 format: {e}")
            
            # Run hashcat with mode 22000 (WPA2/WPA3)
            hashcat_binary = self.config.get('cracking.hashcat_binary', '/usr/bin/hashcat')
            mode = self.config.get('cracking.hashcat_mode', 22000)
            optimization = self.config.get('cracking.hashcat_optimization', '-O')
            workload = self.config.get('cracking.hashcat_workload', '2')
            
            # Create output file path
            output_file = hc22000_file.with_suffix('.out')
            
            # Build hashcat command
            cmd = [
                hashcat_binary,
                f"-m{mode}",  # Mode 22000 for WPA2/WPA3
                optimization,
                f"-w{workload}",
                "--outfile", str(output_file),  # CRITICAL: Specify output file
                "--outfile-format", "2",  # Output format: hash:password
                "--quiet",
                str(hc22000_file),
                str(wordlist_path)
            ]
            
            # Add rules if specified
            rules_file = self.config.get('cracking.rules_file', '')
            if rules_file and Path(rules_file).exists():
                cmd.extend(["-r", rules_file])
                logger.info(f"Using rules file: {rules_file}")
            
            logger.info(f"Running hashcat: {' '.join(cmd[:6])}... [hc22000 file] [wordlist]")
            logger.info(f"Output file: {output_file}")
            
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            
            # Wait for completion or timeout
            try:
                stdout, stderr = process.communicate(timeout=self.job_timeout)
                
                # Log hashcat output for debugging
                if stdout:
                    logger.debug(f"hashcat stdout: {stdout.decode('utf-8', errors='ignore')[:500]}")
                if stderr:
                    logger.debug(f"hashcat stderr: {stderr.decode('utf-8', errors='ignore')[:500]}")
                
            except subprocess.TimeoutExpired:
                logger.warning("Hashcat process timed out")
                process.kill()
                process.wait()
                return False, None, "Cracking timeout"
            
            # Check hashcat return code
            return_code = process.returncode
            logger.info(f"Hashcat finished with return code: {return_code}")
            
            # Return code 0 means password was found
            if return_code == 0:
                logger.info("Hashcat returned 0 - password should be found")
            
            # Check if output file was created and has content
            if output_file.exists():
                output_size = output_file.stat().st_size
                logger.info(f"Output file exists: {output_file}, size: {output_size} bytes")
                
                if output_size > 0:
                    # Read password from output file
                    try:
                        with open(output_file, 'r', encoding='utf-8', errors='ignore') as f:
                            lines = f.readlines()
                            logger.info(f"Output file contains {len(lines)} line(s)")
                            
                            for line in lines:
                                line = line.strip()
                                if not line:
                                    continue
                                
                                logger.debug(f"Parsing output line: {line[:100]}")
                                
                                # Format 2 is hash:password
                                if ':' in line:
                                    parts = line.split(':', 1)
                                    if len(parts) == 2:
                                        password = parts[1].strip()
                                        if password:
                                            logger.info(f"Password found: {password[:20]}... (from {wordlist_name})")
                                            return True, password, wordlist_name
                                
                                # Alternative format: just password on line
                                if line and not line.startswith('WPA*') and not ':' in line:
                                    logger.info(f"Password found (direct format): {line[:20]}... (from {wordlist_name})")
                                    return True, line, wordlist_name
                    except Exception as e:
                        logger.error(f"Error reading output file: {e}")
                        return False, None, f"Error reading password from output: {e}"
                else:
                    logger.warning("Output file is empty")
            else:
                logger.warning(f"Output file does not exist: {output_file}")
            
            # If we get here, password was not found
            logger.info(f"Password not found in wordlist: {wordlist_name}")
            return False, None, f"Password not found in {wordlist_name}"
            
        except FileNotFoundError as e:
            error_msg = str(e)
            if 'hashcat' in error_msg.lower() or not Path(self.config.get('cracking.hashcat_binary', '/usr/bin/hashcat')).exists():
                logger.error(f"hashcat not found at: {self.config.get('cracking.hashcat_binary', '/usr/bin/hashcat')}")
                return False, None, "hashcat binary not found"
            else:
                logger.error(f"hcxpcapngtool not found: {error_msg}")
                return False, None, "hcxpcapngtool not found"
        except Exception as e:
            logger.error(f"Unexpected error during cracking: {e}", exc_info=True)
            return False, None, f"Error: {str(e)}"
        finally:
            # Clean up temporary files
            if hc22000_file and hc22000_file.exists():
                try:
                    hc22000_file.unlink()
                    logger.debug(f"Cleaned up: {hc22000_file}")
                except:
                    pass
            
            if output_file and output_file.exists():
                try:
                    output_file.unlink()
                    logger.debug(f"Cleaned up: {output_file}")
                except:
                    pass


