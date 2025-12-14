#!/usr/bin/env python3
"""
Configuration loader for WPA2 Handshake Processing Server
"""

import yaml
import logging

logger = logging.getLogger(__name__)


class Config:
    """Configuration loader"""
    def __init__(self, config_path: str = "server_config.yaml"):
        with open(config_path, 'r') as f:
            self.data = yaml.safe_load(f)
    
    def get(self, key: str, default=None):
        keys = key.split('.')
        value = self.data
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        return value


