# -*- coding: utf-8 -*-
import datetime
import os
import re
import time
from typing import List, Optional, Tuple

from .config import ConfigManager

_MAX_SCAN_BYTES = 50 * 1024 * 1024

_ANSI_RE = re.compile(r'\x1b\[[0-9;]*m')
_LOG_TS_RE = re.compile(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})')

_SENSITIVE_LINUX = {'/etc', '/root', '/proc', '/sys', '/dev', '/boot', '/sbin', '/bin'}
_SENSITIVE_WIN = set()
for _d in ('Windows', 'ProgramData', 'Recovery', 'System Volume Information'):
    for _drive in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ':
        _SENSITIVE_WIN.add(os.path.normcase(f'{_drive}:\\{_d}'))


def _is_sensitive(path):
    norm = os.path.normcase(os.path.realpath(path))
    checks = _SENSITIVE_WIN if os.name == 'nt' else _SENSITIVE_LINUX
    for s in checks:
        ref = os.path.normcase(s)
        if norm == ref or norm.startswith(ref + os.sep):
            return True
    return False


def _is_subpath(child, parent):
    rc = os.path.normcase(os.path.realpath(child))
    rp = os.path.normcase(os.path.realpath(parent))
    return rc == rp or rc.startswith(rp + os.sep)


def _get_config():
    return ConfigManager()


def _validate_file(filepath):
    folders = _get_config().get_folders()
    if not folders:
        return False
    for folder in folders:
        if _is_subpath(filepath, folder):
            return True
    return False


def _validate_folder_access(folder_path):
    folders = _get_config().get_folders()
    if not folders:
        return False
    for folder in folders:
        if _is_subpath(folder_path, folder):
            return True
    return False


def _decode_line(raw):
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        return raw.decode('gbk', errors='replace')


def _strip_ansi(text):
    return _ANSI_RE.sub('', text)


def _parse_log_time(line):
    m = _LOG_TS_RE.search(line)
    if m:
        try:
            return datetime.datetime.strptime(m.group(1), '%Y-%m-%d %H:%M:%S')
        except ValueError:
            pass
    return None


def _parse_dt(s):
    if not s:
        return None
    for fmt in (
        '%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M', '%Y-%m-%d %H', '%Y-%m-%d',
        '%Y-%m-%dT%H:%M:%S', '%Y-%m-%dT%H:%M', '%Y-%m-%dT%H',
        '%Y/%m/%d %H:%M:%S', '%Y/%m/%d %H:%M', '%Y/%m/%d',
    ):
        try:
            return datetime.datetime.strptime(s.strip(), fmt)
        except ValueError:
            continue
    return None


def _bisect_log_offset(filepath, target_dt):
    file_size = os.path.getsize(filepath)
    if file_size == 0:
        return 0
    with open(filepath, 'rb') as f:
        lo, hi = 0, file_size
        while lo < hi:
            mid = (lo + hi) // 2
            f.seek(mid)
            if mid > 0:
                f.readline()
            dt = None
            for _ in range(50):
                raw = f.readline()
                if not raw:
                    break
                dt = _parse_log_time(_decode_line(raw))
                if dt is not None:
                    break
            if dt is None:
                hi = mid
            elif dt < target_dt:
                lo = mid + 1
            else:
                hi = mid
        return max(0, lo - 256)


def _read_log_lines_range(filepath, max_lines, start_offset=0, end_offset=None):
    try:
        with open(filepath, 'rb') as f:
            f.seek(0, 2)
            file_size = f.tell()
            if file_size == 0:
                return []
            if end_offset is None or end_offset > file_size:
                end_offset = file_size
            if start_offset < 0:
                start_offset = 0
            if start_offset >= end_offset:
                return []
            actual_start = max(start_offset, end_offset - _MAX_SCAN_BYTES)
            lines = []
            chunk_size = 65536
            pos = end_offset
            partial = b''
            while pos > actual_start and len(lines) < max_lines + 1:
                read_size = min(chunk_size, pos - actual_start)
                pos -= read_size
                f.seek(pos)
                chunk = f.read(read_size) + partial
                chunk_lines = chunk.split(b'\n')
                partial = chunk_lines[0]
                lines = chunk_lines[1:] + lines
            if partial:
                lines = [partial] + lines
            result = lines[-max_lines:]
            return [_decode_line(line) for line in result]
    except Exception:
        return []


def _read_log_tail(filepath, max_lines=1000):
    try:
        with open(filepath, 'rb') as f:
            f.seek(0, 2)
            file_size = f.tell()
            if file_size == 0:
                return []
            lines = []
            chunk_size = 8192
            remaining = file_size
            partial = b''
            while remaining > 0 and len(lines) < max_lines + 1:
                read_size = min(chunk_size, remaining)
                remaining -= read_size
                f.seek(remaining)
                chunk = f.read(read_size) + partial
                chunk_lines = chunk.split(b'\n')
                partial = chunk_lines[0]
                lines = chunk_lines[1:] + lines
            if partial:
                lines = [partial] + lines
            result_lines = lines[-max_lines:]
            return [_decode_line(line) for line in result_lines]
    except Exception:
        return []


_ANSI_RE_B = re.compile(rb'\x1b\[[0-9;]*m')


def _grep_fast(filepath, keyword, max_lines=200, start_offset=0, end_offset=None):
    try:
        file_size = os.path.getsize(filepath)
        if end_offset is None or end_offset > file_size:
            end_offset = file_size
        if start_offset < 0:
            start_offset = 0
        if start_offset >= end_offset:
            return []
        actual_start = max(start_offset, end_offset - _MAX_SCAN_BYTES)

        with open(filepath, 'rb') as f:
            f.seek(actual_start)
            data = f.read(end_offset - actual_start)

        kw_lower = keyword.lower()
        kw_variants = set()
        try:
            kw_variants.add(kw_lower.encode('utf-8'))
        except Exception:
            pass
        try:
            gb = kw_lower.encode('gbk')
            kw_variants.add(gb)
        except Exception:
            pass
        if not kw_variants:
            return []

        ts_prefix = re.compile(rb'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}')

        raw_lines = data.split(b'\n')
        entries = []
        for raw in raw_lines:
            if not raw.strip():
                continue
            cleaned = _ANSI_RE_B.sub(b'', raw).lstrip()
            if ts_prefix.match(cleaned):
                entries.append([raw])
            elif entries:
                entries[-1].append(raw)
            else:
                entries.append([raw])

        matches = []
        for entry in entries:
            entry_blob = _ANSI_RE_B.sub(b'', b'\n'.join(entry)).lower()
            if any(kb in entry_blob for kb in kw_variants):
                for raw_line in entry:
                    matches.append(_strip_ansi(_decode_line(raw_line)))

        return matches[-max_lines:]
    except Exception:
        return []


def _format_size(size):
    if size < 1024:
        return f'{size} B'
    if size < 1024 * 1024:
        return f'{size / 1024:.1f} KB'
    if size < 1024 * 1024 * 1024:
        return f'{size / (1024 * 1024):.1f} MB'
    return f'{size / (1024 * 1024 * 1024):.2f} GB'
