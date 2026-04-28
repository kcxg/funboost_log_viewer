# -*- coding: utf-8 -*-
import datetime
import os
import re
import time
import logging
from typing import List, Optional, Tuple

from .config import ConfigManager

logger = logging.getLogger(__name__)

_DEFAULT_MAX_SCAN_BYTES = 50 * 1024 * 1024
_DEFAULT_MAX_TAIL_SCAN_BYTES = 50 * 1024 * 1024  # 尾部读取最大扫描范围

_ANSI_RE = re.compile(r'\x1b\[[0-9;]*m')
_LOG_TS_RE = re.compile(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)')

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


def _get_max_scan_bytes():
    """从配置读取最大扫描字节数，未配置则使用默认值"""
    config = _get_config()
    return config.get('max_scan_bytes', _DEFAULT_MAX_SCAN_BYTES)


def _validate_file(filepath):
    """验证文件路径是否在授权目录内（同时防止符号链接绕过）"""
    folders = _get_config().get_folders()
    if not folders:
        return False
    # 检查原始路径和真实路径（防符号链接攻击）
    real_filepath = os.path.realpath(filepath)
    paths_to_check = {filepath, real_filepath}
    # 原始路径必须在授权目录内
    for folder in folders:
        if _is_subpath(filepath, folder):
            # 真实路径也必须在授权目录内（防止在授权目录内创建指向敏感位置的符号链接）
            if any(_is_subpath(real_filepath, f) for f in folders):
                return True
            logger.warning(f"路径验证失败: 符号链接指向授权范围外 - {filepath} -> {real_filepath}")
            return False
    return False


def _validate_folder_access(folder_path):
    """验证目录路径是否在授权目录内或就是授权目录本身"""
    folders = _get_config().get_folders()
    if not folders:
        return False
    real_folder = os.path.realpath(folder_path)
    for folder in folders:
        if _is_subpath(folder_path, folder):
            # 真实路径也需在授权范围内
            if any(_is_subpath(real_folder, f) for f in folders):
                return True
            logger.warning(f"目录验证失败: 符号链接指向授权范围外 - {folder_path} -> {real_folder}")
            return False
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
        ts_str = m.group(1)
        for fmt in ('%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%d %H:%M:%S'):
            try:
                return datetime.datetime.strptime(ts_str, fmt)
            except ValueError:
                continue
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
            actual_start = max(start_offset, end_offset - _get_max_scan_bytes())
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
    except PermissionError:
        logger.error(f"无权限读取文件: {filepath}")
        return []
    except OSError as e:
        logger.error(f"读取文件失败: {filepath}, 错误: {e}")
        return []
    except Exception as e:
        logger.exception(f"读取日志范围异常: {filepath}")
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
            remaining = min(file_size, _DEFAULT_MAX_TAIL_SCAN_BYTES)
            start_pos = file_size - remaining
            partial = b''
            while remaining > 0 and len(lines) < max_lines + 1:
                read_size = min(chunk_size, remaining)
                remaining -= read_size
                f.seek(start_pos + remaining)
                chunk = f.read(read_size) + partial
                chunk_lines = chunk.split(b'\n')
                partial = chunk_lines[0]
                lines = chunk_lines[1:] + lines
            if partial:
                lines = [partial] + lines
            result_lines = lines[-max_lines:]
            return [_decode_line(line) for line in result_lines]
    except PermissionError:
        logger.error(f"无权限读取文件: {filepath}")
        return []
    except OSError as e:
        logger.error(f"读取文件尾部失败: {filepath}, 错误: {e}")
        return []
    except Exception as e:
        logger.exception(f"读取日志尾部异常: {filepath}")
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
        actual_start = max(start_offset, end_offset - _get_max_scan_bytes())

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
    except PermissionError:
        logger.error(f"无权限搜索文件: {filepath}")
        return []
    except OSError as e:
        logger.error(f"搜索文件失败: {filepath}, 错误: {e}")
        return []
    except Exception as e:
        logger.exception(f"搜索日志异常: {filepath}")
        return []


def _format_size(size):
    if size < 1024:
        return f'{size} B'
    if size < 1024 * 1024:
        return f'{size / 1024:.1f} KB'
    if size < 1024 * 1024 * 1024:
        return f'{size / (1024 * 1024):.1f} MB'
    return f'{size / (1024 * 1024 * 1024):.2f} GB'


# ============================================================
#  公共接口 — 供 routes 和外部调用，不再暴露内部函数
# ============================================================

def validate_filepath(filepath: str) -> bool:
    """验证文件路径是否在授权目录内（防符号链接攻击）"""
    return _validate_file(filepath)


def validate_folder(folder_path: str) -> bool:
    """验证目录路径是否可访问（防符号链接攻击）"""
    return _validate_folder_access(folder_path)


def is_sensitive_path(path: str) -> bool:
    """检查路径是否属于系统敏感目录"""
    return _is_sensitive(path)


def read_log_content(
    filepath: str,
    keyword: str = '',
    time_start: str = '',
    time_end: str = '',
    max_lines: int = 200,
) -> dict:
    """
    读取日志内容（公共接口）

    返回: {
        'lines': [...],       # 日志行
        'file_size': int,     # 文件大小
        'file_mtime': str,    # 修改时间
    }
    """
    file_stat = os.stat(filepath)
    file_size = file_stat.st_size
    file_mtime = datetime.datetime.fromtimestamp(
        file_stat.st_mtime
    ).strftime('%Y-%m-%d %H:%M:%S')

    dt_start = _parse_dt(time_start)
    dt_end = _parse_dt(time_end)

    start_off = 0
    end_off = file_size

    if dt_start:
        start_off = _bisect_log_offset(filepath, dt_start)
    if dt_end:
        end_off = _bisect_log_offset(filepath, dt_end + datetime.timedelta(seconds=1))

    if start_off >= end_off and (dt_start or dt_end):
        return {
            'lines': [], 'total': 0,
            'file_size': file_size, 'file_size_str': _format_size(file_size),
            'file_mtime': file_mtime,
        }

    if keyword:
        result_lines = _grep_fast(filepath, keyword, max_lines, start_off, end_off)
        return {
            'lines': result_lines, 'total': len(result_lines),
            'file_size': file_size, 'file_size_str': _format_size(file_size),
            'file_mtime': file_mtime,
        }

    raw_lines = _read_log_lines_range(filepath, max_lines * 3, start_off, end_off)

    entries = []
    has_any_ts = False
    for line in raw_lines:
        if not line.strip():
            continue
        clean = _strip_ansi(line)
        lt = _parse_log_time(clean)
        if lt:
            has_any_ts = True
            entries.append((lt, [clean]))
        else:
            if entries:
                entries[-1][1].append(clean)
            else:
                entries.append((None, [clean]))

    filtered = []
    for entry_time, entry_lines in entries:
        if dt_start or dt_end:
            if entry_time is not None:
                if dt_start and entry_time < dt_start:
                    continue
                if dt_end and entry_time > dt_end:
                    continue
            elif has_any_ts:
                continue
        filtered.extend(entry_lines)

    result_lines = filtered[-max_lines:]

    return {
        'lines': result_lines, 'total': len(result_lines),
        'file_size': file_size, 'file_size_str': _format_size(file_size),
        'file_mtime': file_mtime,
    }


def format_size(size: int) -> str:
    """格式化文件大小为人类可读字符串"""
    return _format_size(size)
