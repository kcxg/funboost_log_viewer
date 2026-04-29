# -*- coding: utf-8 -*-
import json
import os
import fcntl
from typing import List, Optional


class ConfigManager:
    _instance = None

    def __new__(cls, config_path: str = None):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self, config_path: str = None):
        if self._initialized:
            return
        self._initialized = True
        self.config_path = config_path or os.path.join(
            os.path.dirname(os.path.dirname(__file__)), 'config.json'
        )
        self._load()

    def _load(self):
        if not os.path.exists(self.config_path):
            self._save({
                "authorized_folders": [],
                "stream_max_seconds": 300,
                "max_scan_bytes": 52428800,
                "host": "0.0.0.0",
                "port": 5999,
                "secret_key": "change-me-in-production"
            })
        with open(self.config_path, 'r', encoding='utf-8') as f:
            self._config = json.load(f)

    def _save(self, config: dict):
        with open(self.config_path, 'w', encoding='utf-8') as f:
            json.dump(config, f, indent=4, ensure_ascii=False)
        self._config = config

    def _write_lock(self):
        self._lock_file = open(self.config_path + '.lock', 'w')
        fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_EX)

    def _write_unlock(self):
        if hasattr(self, '_lock_file'):
            fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_UN)
            self._lock_file.close()

    def get(self, key: str, default=None):
        return self._config.get(key, default)

    def get_folders(self) -> List[str]:
        return self._config.get("authorized_folders", [])

    def add_folder(self, folder: str) -> bool:
        self._write_lock()
        try:
            folders = self.get_folders()
            if folder not in folders:
                folders.append(folder)
                self._config["authorized_folders"] = folders
                self._save(self._config)
            return True
        finally:
            self._write_unlock()

    def remove_folder(self, folder: str) -> bool:
        self._write_lock()
        try:
            folders = self.get_folders()
            if folder in folders:
                folders.remove(folder)
                self._config["authorized_folders"] = folders
                self._save(self._config)
            return True
        finally:
            self._write_unlock()

    def set_folders(self, folders: List[str]):
        self._write_lock()
        try:
            self._config["authorized_folders"] = folders
            self._save(self._config)
        finally:
            self._write_unlock()
