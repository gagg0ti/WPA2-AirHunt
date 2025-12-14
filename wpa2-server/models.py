#!/usr/bin/env python3
"""
Data models for WPA2 Handshake Processing Server
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from datetime import datetime


@dataclass
class CrackingJob:
    """Cracking job information"""
    file_path: Path
    status: str  # queued, running, completed, failed
    wordlist_index: int
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    password: Optional[str] = None
    error: Optional[str] = None


