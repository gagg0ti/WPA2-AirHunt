#!/usr/bin/env python3
"""Data models for network and location information"""

from dataclasses import dataclass
from typing import Optional, List


@dataclass
class NetworkInfo:
    """Network information"""
    ssid: str
    bssid: str
    channel: int
    signal_dbm: int
    encryption: str
    clients: List[str]


@dataclass
class LocationInfo:
    """Geographic location information"""
    latitude: float
    longitude: float
    accuracy: Optional[float] = None
    source: str = "unknown"


