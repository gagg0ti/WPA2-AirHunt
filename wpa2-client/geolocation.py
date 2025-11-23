#!/usr/bin/env python3
"""Geolocation provider with automatic device detection"""

import os
import platform
import subprocess
import time
import json
import logging
from typing import Optional, List
import requests

from models import LocationInfo

logger = logging.getLogger(__name__)


class GeolocationProvider:
    """Geolocation provider with automatic device detection"""
    
    def __init__(self, config):
        self.config = config
        self.cached_location = None
        self.cache_timestamp = None
        self.device_type = self._detect_device_type()
        logger.info(f"Detected device type: {self.device_type}")
    
    def _detect_device_type(self) -> str:
        """Detect device type"""
        if os.path.exists("/system/build.prop"):
            if os.path.exists("/system/etc/nethunter"):
                return "nethunter"
            return "android"
        if platform.system() == "Linux":
            return "linux"
        return "unknown"
    
    def get_location(self) -> Optional[LocationInfo]:
        """Get location with automatic fallback"""
        # Check cache
        if self.cached_location and self._is_cache_valid():
            return self.cached_location
        
        # Try providers in order
        providers = self._get_provider_order()
        
        for provider_name in providers:
            try:
                location = self._try_provider(provider_name)
                if location:
                    self.cached_location = location
                    self.cache_timestamp = time.time()
                    logger.info(f"Geolocation obtained: {location.latitude}, {location.longitude} [{location.source}]")
                    if self.config.get('geolocation.show_errors', True):
                        print(f"Geolocation: {location.latitude}, {location.longitude} [{location.source}]")
                    return location
            except Exception as e:
                logger.debug(f"Geolocation provider '{provider_name}' failed: {e}")
                continue
        
        # All providers failed
        error_msg = "Geolocation device not found - unable to get location"
        if self.config.get('geolocation.show_errors', True):
            print(f"WARNING: {error_msg}")
            print("  - Trying Android GPS... (failed)")
            print("  - Trying Android Network... (failed)")
            print("  - Trying GPSD... (failed)")
            print("  - Trying IP geolocation... (failed)")
            print("  - Continuing without geolocation")
        logger.warning(error_msg)
        return None
    
    def _get_provider_order(self) -> List[str]:
        """Get provider order based on device type"""
        provider = self.config.get('geolocation.provider', 'auto')
        if provider == "auto":
            if self.device_type in ["android", "nethunter"]:
                return ["android_gps", "android_network", "gpsd", "ipapi"]
            elif self.device_type == "linux":
                return ["gpsd", "ipapi"]
            else:
                return ["ipapi"]
        else:
            return [provider]
    
    def _try_provider(self, provider_name: str) -> Optional[LocationInfo]:
        """Try a specific geolocation provider"""
        if provider_name == "android_gps":
            return self._get_android_gps()
        elif provider_name == "android_network":
            return self._get_android_network()
        elif provider_name == "gpsd":
            return self._get_gpsd()
        elif provider_name == "ipapi":
            return self._get_ipapi()
        return None
    
    def _get_android_gps(self) -> Optional[LocationInfo]:
        """Get location from Android GPS (termux-location)"""
        try:
            result = subprocess.run(
                ["termux-location"],
                capture_output=True,
                timeout=self.config.get('geolocation.android.timeout', 10),
                text=True
            )
            if result.returncode == 0:
                data = json.loads(result.stdout)
                return LocationInfo(
                    latitude=data["latitude"],
                    longitude=data["longitude"],
                    accuracy=data.get("accuracy", 0),
                    source="android_gps"
                )
        except Exception as e:
            logger.debug(f"Android GPS failed: {e}")
        return None
    
    def _get_android_network(self) -> Optional[LocationInfo]:
        """Get location from Android network location"""
        try:
            result = subprocess.run(
                ["termux-location", "-p", "network"],
                capture_output=True,
                timeout=self.config.get('geolocation.android.timeout', 10),
                text=True
            )
            if result.returncode == 0:
                data = json.loads(result.stdout)
                return LocationInfo(
                    latitude=data["latitude"],
                    longitude=data["longitude"],
                    accuracy=data.get("accuracy", 0),
                    source="android_network"
                )
        except Exception as e:
            logger.debug(f"Android network location failed: {e}")
        return None
    
    def _get_gpsd(self) -> Optional[LocationInfo]:
        """Get location from GPSD"""
        try:
            import gpsd
            gpsd.connect(
                host=self.config.get('geolocation.gpsd.host', '127.0.0.1'),
                port=self.config.get('geolocation.gpsd.port', 2947)
            )
            packet = gpsd.get_current()
            if packet.mode >= 2:  # Has 2D fix
                return LocationInfo(
                    latitude=packet.lat,
                    longitude=packet.lon,
                    accuracy=packet.eps,
                    source="gpsd"
                )
        except Exception as e:
            logger.debug(f"GPSD failed: {e}")
        return None
    
    def _get_ipapi(self) -> Optional[LocationInfo]:
        """Get location from IP-based geolocation"""
        try:
            service = self.config.get('geolocation.ipapi.service', 'ipapi.co')
            if service == "ipapi.co":
                response = requests.get(
                    'https://ipapi.co/json/',
                    timeout=self.config.get('geolocation.ipapi.timeout', 5)
                )
                data = response.json()
                return LocationInfo(
                    latitude=data.get('latitude'),
                    longitude=data.get('longitude'),
                    source="ipapi"
                )
        except Exception as e:
            logger.debug(f"IP geolocation failed: {e}")
        return None
    
    def _is_cache_valid(self) -> bool:
        """Check if cached location is still valid"""
        if not self.cache_timestamp:
            return False
        cache_duration = self.config.get('geolocation.cache_duration', 60)
        return (time.time() - self.cache_timestamp) < cache_duration


