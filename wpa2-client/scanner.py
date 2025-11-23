#!/usr/bin/env python3
"""WiFi network scanner using airodump-ng"""

import os
import platform
import subprocess
import time
import csv
import signal
import logging
from typing import List

from models import NetworkInfo

logger = logging.getLogger(__name__)


class WiFiScanner:
    """WiFi network scanner using airodump-ng"""
    
    def __init__(self, interface: str, config):
        self.interface = interface
        self.config = config
        self.scan_process = None
        self._verify_interface()
    
    def _verify_interface(self):
        """Verify that the interface exists"""
        if platform.system() == 'Linux':
            # Check if interface exists
            try:
                result = subprocess.run(
                    ['ip', 'link', 'show', self.interface],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=5
                )
                if result.returncode != 0:
                    logger.warning(f"Interface {self.interface} may not exist or may not be accessible")
            except FileNotFoundError:
                # Try alternative method
                try:
                    result = subprocess.run(
                        ['ifconfig', self.interface],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        timeout=5
                    )
                    if result.returncode != 0:
                        logger.warning(f"Interface {self.interface} may not exist or may not be accessible")
                except FileNotFoundError:
                    logger.warning("Could not verify interface (ip/ifconfig not found)")
            except Exception as e:
                logger.debug(f"Interface verification failed: {e}")
    
    def scan_networks(self) -> List[NetworkInfo]:
        """Scan for WPA2 networks"""
        self.scan_process = None
        try:
            # Start airodump-ng scan
            import tempfile
            temp_dir = tempfile.gettempdir()
            scan_file = os.path.join(temp_dir, "scan_output")
            
            # Clean up any existing scan files
            for i in range(1, 10):
                old_file = f"{scan_file}-0{i}.csv"
                if os.path.exists(old_file):
                    try:
                        os.remove(old_file)
                    except:
                        pass
            
            cmd = [
                "airodump-ng",
                "-w", scan_file,
                "--output-format", "csv",
                "--write-interval", "1",
                self.interface
            ]
            
            logger.debug(f"Starting airodump-ng with command: {' '.join(cmd)}")
            
            # Run scan for specified duration
            duration = self.config.get('scanning.scan_duration', 10)
            logger.info(f"Running scan for {duration} seconds...")
            
            # Create process with platform-specific settings
            popen_kwargs = {
                'stdout': subprocess.PIPE,
                'stderr': subprocess.PIPE
            }
            
            # On Unix-like systems, create a new process group
            if hasattr(os, 'setsid') and platform.system() != 'Windows':
                popen_kwargs['preexec_fn'] = os.setsid
            
            self.scan_process = subprocess.Popen(cmd, **popen_kwargs)
            
            # Let the scan run for the specified duration
            # airodump-ng runs continuously, so we sleep then terminate
            time.sleep(duration)
            
            logger.debug("Scan duration reached, terminating process...")
            # Terminate the process (or process group on Unix)
            if hasattr(os, 'killpg') and platform.system() != 'Windows':
                try:
                    os.killpg(os.getpgid(self.scan_process.pid), signal.SIGTERM)
                except:
                    self.scan_process.terminate()
            else:
                self.scan_process.terminate()
            
            # Wait for termination with timeout
            try:
                self.scan_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                logger.warning("Process did not terminate, forcing kill...")
                if hasattr(os, 'killpg') and platform.system() != 'Windows':
                    try:
                        os.killpg(os.getpgid(self.scan_process.pid), signal.SIGKILL)
                    except:
                        self.scan_process.kill()
                else:
                    self.scan_process.kill()
                try:
                    self.scan_process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
            
            # Give a moment for file to be written
            time.sleep(0.5)
            
            # Parse CSV output - try multiple possible file names
            networks = []
            csv_file = None
            for i in range(1, 10):
                test_file = f"{scan_file}-0{i}.csv"
                if os.path.exists(test_file):
                    csv_file = test_file
                    logger.debug(f"Found scan output file: {csv_file}")
                    break
            
            if csv_file:
                networks = self._parse_scan_output(csv_file)
                logger.info(f"Parsed {len(networks)} networks from scan output")
            else:
                logger.warning("No scan output file found - airodump-ng may not have produced output")
                # Try to read stderr for error messages
                if self.scan_process and self.scan_process.stderr:
                    try:
                        stderr_output = self.scan_process.stderr.read().decode('utf-8', errors='ignore')
                        if stderr_output:
                            logger.error(f"airodump-ng stderr: {stderr_output[:500]}")
                    except:
                        pass
            
            # Filter WPA2 networks
            wpa2_networks = [n for n in networks if 'WPA2' in n.encryption]
            logger.info(f"Found {len(wpa2_networks)} WPA2 networks")

            # Filter by whitelisted SSIDs
            whitelisted = self.config.get('whitelisted_ssids', [])
            filtered = [n for n in wpa2_networks if n.ssid in whitelisted]            
            return filtered
            
            # return wpa2_networks
            
        except FileNotFoundError:
            logger.error("airodump-ng not found. Please install aircrack-ng suite.")
            return []
        except PermissionError:
            logger.error("Permission denied. airodump-ng requires root privileges. Try running with sudo.")
            return []
        except Exception as e:
            logger.error(f"Scan failed: {e}", exc_info=True)
            return []
        finally:
            if self.scan_process:
                try:
                    if self.scan_process.poll() is None:  # Process still running
                        if hasattr(os, 'killpg') and platform.system() != 'Windows':
                            try:
                                os.killpg(os.getpgid(self.scan_process.pid), signal.SIGKILL)
                            except:
                                self.scan_process.kill()
                        else:
                            self.scan_process.kill()
                        try:
                            self.scan_process.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            pass
                except Exception as e:
                    logger.debug(f"Error cleaning up scan process: {e}")
                self.scan_process = None
    
    def _parse_scan_output(self, csv_file: str) -> List[NetworkInfo]:
        """Parse airodump-ng CSV output and collect associated clients"""
        network_map = {}
        client_map = {}
        parsing_clients = False
        
        try:
            with open(csv_file, 'r') as f:
                reader = csv.reader(f)
                for row in reader:
                    if not row:
                        continue
                    
                    first_col = row[0].strip()
                    
                    if first_col == "BSSID":
                        parsing_clients = False
                        continue
                    
                    if first_col == "Station MAC":
                        parsing_clients = True
                        continue
                    
                    if not parsing_clients:
                        if len(row) < 14:
                            continue
                        try:
                            bssid = first_col
                            if not bssid:
                                continue
                            
                            ssid = row[13].strip() if len(row) > 13 else ""
                            channel = self._parse_channel(row[3] if len(row) > 3 else "")
                            signal = self._parse_signal(row[8] if len(row) > 8 else "")
                            encryption = row[5].strip() if len(row) > 5 else ""
                            
                            network = network_map.get(bssid)
                            if not network:
                                network = NetworkInfo(
                                    ssid=ssid,
                                    bssid=bssid,
                                    channel=channel,
                                    signal_dbm=signal,
                                    encryption=encryption,
                                    clients=[]
                                )
                                network_map[bssid] = network
                            else:
                                # Update fields if better data becomes available
                                if ssid and not network.ssid:
                                    network.ssid = ssid
                                if channel > 0 and network.channel <= 0:
                                    network.channel = channel
                                if signal > network.signal_dbm:
                                    network.signal_dbm = signal
                        except (ValueError, IndexError):
                            continue
                    else:
                        # Client section
                        if len(row) < 6:
                            continue
                        station_mac = first_col
                        associated_bssid = row[5].strip()
                        
                        if (not station_mac or station_mac.lower() == "not associated" or
                                not associated_bssid):
                            continue
                        
                        client_map.setdefault(associated_bssid, set()).add(station_mac)
        
            # Attach clients to corresponding networks
            for bssid, network in network_map.items():
                clients = client_map.get(bssid)
                if clients:
                    network.clients = list(clients)
            
            networks = list(network_map.values())
        
        except FileNotFoundError:
            logger.warning(f"Scan output file not found: {csv_file}")
            networks = []
        except Exception as e:
            logger.error(f"Error parsing scan output: {e}")
            networks = []
        
        return networks
    
    @staticmethod
    def _parse_channel(channel_value: str) -> int:
        """Parse and normalize channel value from airodump output."""
        channel_value = (channel_value or "").strip()
        if not channel_value:
            return 0
        
        try:
            # Some outputs include decimals or extra whitespace
            return int(float(channel_value))
        except ValueError:
            return 0
    
    @staticmethod
    def _parse_signal(signal_value: str) -> int:
        """Parse signal strength from airodump output."""
        signal_value = (signal_value or "").strip()
        if not signal_value:
            return -100
        
        try:
            return int(signal_value)
        except ValueError:
            # Remove any trailing decorations (e.g., " -45*" or "-45 ")
            cleaned = ''.join(ch for ch in signal_value if ch in "-0123456789")
            try:
                return int(cleaned)
            except ValueError:
                return -100


