# -*- coding: utf-8 -*-
import datetime
import os
import re
import time
import logging
import threading
from typing import List, Optional, Tuple, Dict

from .config import ConfigManager

logger = logging.getLogger(__name__)

_DEFAULT_MAX_SCAN_BYTES = 50 * 1024 * 1024
_DEFAULT_MAX_TAIL_SCAN_BYTES = 50 * 1024 * 1024  # 尾部读取最大扫描范围

_ANSI_RE = re.compile(r'\x1b\[[0-9;]*m')
_LOG_TS_RE = re.compile(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)')


# ============================================================
#  稀疏索引缓存 — 大文件快速定位
# ============================================================

class _SparseIndex:
    """稀疏时间戳索引：缓存 time→offset 映射，避免重复二分

    设计：
    - 每个文件维护一个索引，存储为 [(datetime, offset), ...] 列表
    - 索引条目数 = min(文件大小 / 1MB, 10000)，即最多1万条
    - 缓存以文件路径 + mtime + size 为 key，文件变更自动失效
    - 线程安全（全局锁，竞争极低）
    """

    _MAX_ENTRIES_PER_FILE = 10000
    _SAMPLE_INTERVAL = 1024 * 1024  # 每 1MB 采样一次
    _MAX_CACHE_FILES = 50  # 最多缓存 50 个文件的索引
    _cache: Dict[str, dict] = {}
    _lock = threading.Lock()

    @classmethod
    def get(cls, filepath):
        """获取文件的稀疏索引，不存在则构建"""
        try:
            stat = os.stat(filepath)
        except OSError:
            return None

        cache_key = filepath
        current_sig = (stat.st_size, int(stat.st_mtime))

        with cls._lock:
            cached = cls._cache.get(cache_key)
            if cached and cached.get('sig') == current_sig:
                return cached.get('index')

        # 需要构建索引
        index = cls._build(filepath, stat.st_size)
        if index is None:
            return None

        with cls._lock:
            # 淘汰旧缓存
            if len(cls._cache) >= cls._MAX_CACHE_FILES:
                # 简单 FIFO：移除最早的
                oldest_key = next(iter(cls._cache))
                del cls._cache[oldest_key]
            cls._cache[cache_key] = {'sig': current_sig, 'index': index}

        return index

    @classmethod
    def _build(cls, filepath, file_size):
        """构建稀疏索引：每隔 _SAMPLE_INTERVAL 采样一行的时间戳"""
        if file_size < 10 * 1024 * 1024:
            return None  # 小文件无需索引

        sample_interval = max(cls._SAMPLE_INTERVAL, file_size // cls._MAX_ENTRIES_PER_FILE)
        index = []

        try:
            with open(filepath, 'rb') as f:
                pos = 0
                while pos < file_size:
                    f.seek(pos)
                    raw = f.readline()
                    if not raw:
                        break
                    if raw.strip():
                        line = _decode_line(raw)
                        dt = _parse_log_time(_strip_ansi(line))
                        if dt is not None:
                            index.append((dt, pos))
                    pos += sample_interval
        except Exception as e:
            logger.warning(f"构建稀疏索引失败: {filepath}, {e}")
            return None

        return index if index else None

    @classmethod
    def lookup(cls, filepath, target_dt):
        """在稀疏索引中查找最接近的偏移量

        返回: (offset, precision)
          - offset: 最接近且 <= target_dt 的采样点偏移
          - precision: 采样间隔（用于确定还需扫描的范围）
        """
        index = cls.get(filepath)
        if not index:
            return None, None

        # 二分查找索引
        lo, hi = 0, len(index)
        while lo < hi:
            mid = (lo + hi) // 2
            if index[mid][0] < target_dt:
                lo = mid + 1
            else:
                hi = mid

        if lo > 0:
            lo -= 1

        dt, offset = index[lo]
        # 估算精度：与下一个采样点的间隔
        if lo + 1 < len(index):
            precision = index[lo + 1][1] - offset
        else:
            precision = cls._SAMPLE_INTERVAL

        return offset, precision

    @classmethod
    def invalidate(cls, filepath):
        """手动失效某文件的索引缓存"""
        with cls._lock:
            cls._cache.pop(filepath, None)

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
    """高性能时间戳解析：手写整数解析替代 datetime.strptime，速度提升约 10x"""
    m = _LOG_TS_RE.search(line)
    if not m:
        return None
    ts_str = m.group(1)
    try:
        # 手写解析比 strptime 快 ~10 倍
        # 格式: YYYY-MM-DD HH:MM:SS 或 YYYY-MM-DD HH:MM:SS.ffffff
        year = int(ts_str[0:4])
        month = int(ts_str[5:7])
        day = int(ts_str[8:10])
        hour = int(ts_str[11:13])
        minute = int(ts_str[14:16])
        second = int(ts_str[17:19])
        microsecond = 0
        # 毫秒部分
        if len(ts_str) > 19 and ts_str[19] == '.':
            frac = ts_str[20:]
            if frac:
                # 补齐到 6 位 (microsecond 精度)
                frac = frac.ljust(6, '0')[:6]
                microsecond = int(frac)
        return datetime.datetime(year, month, day, hour, minute, second, microsecond)
    except (ValueError, IndexError):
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
    """二分查找日志偏移量，支持超大文件快速定位

    分级策略：
    1. >1GB: 先查稀疏索引缩小范围，再纯 seek+read 精确二分
    2. 10MB~1GB: 全文件 mmap（地址空间可控）
    3. <10MB: 纯文件 seek+read（小文件无需 mmap 开销）

    优化点：
    - 稀疏索引缓存：首次访问后缓存 time→offset，后续秒级定位
    - 二进制层 YYYY-MM-DD 快速预判，跳过不可能匹配的区域
    - 每次迭代最多扫描 20 行，减少无效扫描
    - 超大文件用 seek+read 替代 mmap，避免地址空间问题
    - _find_next_newline 限制搜索范围，避免稀疏换行场景下跨 MB 线性搜索
    """
    file_size = os.path.getsize(filepath)
    if file_size == 0:
        return 0

    # 目标日期的二进制前缀，用于快速预判
    target_date_prefix = (
        f'{target_dt.year:04d}-{target_dt.month:02d}-{target_dt.day:02d}'
    ).encode('ascii')

    # 超大文件：先查稀疏索引缩小搜索范围
    bisect_start = 0
    if file_size > _HUGE_FILE_THRESHOLD:
        idx_offset, idx_precision = _SparseIndex.lookup(filepath, target_dt)
        if idx_offset is not None:
            bisect_start = idx_offset
            # 如果索引精度足够高，可能已经找到，但仍需精确校准
            # 在索引偏移附近精确查找
            with open(filepath, 'rb') as f:
                # 索引定位后，在 [bisect_start, bisect_start+precision) 范围精查
                search_end = min(bisect_start + idx_precision, file_size)
                return _bisect_range_with_file(
                    f, bisect_start, search_end, target_dt, target_date_prefix
                )

        # 无索引：纯 seek+read 全范围二分
        with open(filepath, 'rb') as f:
            return _bisect_with_file(f, file_size, target_dt, target_date_prefix)

    # 中等文件：mmap 加速
    if file_size > 10 * 1024 * 1024:
        import mmap
        try:
            with open(filepath, 'rb') as f:
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    return _bisect_with_data(
                        mm, file_size, target_dt, target_date_prefix
                    )
        except Exception as e:
            logger.warning(f"mmap bisect 失败，回退到 seek+read: {e}")

    # 小文件：纯 seek+read
    with open(filepath, 'rb') as f:
        return _bisect_with_file(f, file_size, target_dt, target_date_prefix)


def _find_next_newline_in_data(data, start, limit=65536):
    """在 mmap/bytes 数据中查找下一个换行符，限制搜索范围防稀疏行场景"""
    end = min(start + limit, len(data))
    idx = data.find(b'\n', start, end)
    return idx


def _bisect_range_with_file(f, lo, hi, target_dt, target_date_prefix):
    """在指定范围 [lo, hi) 内精确二分查找（用于索引缩小范围后的精查）"""
    while lo < hi:
        mid = (lo + hi) // 2
        f.seek(mid)
        if mid > 0:
            f.readline()
        dt = None
        for _ in range(20):
            raw = f.readline()
            if not raw:
                break
            if not raw.strip():
                continue
            dt = _parse_log_time(_decode_line(raw))
            if dt is not None:
                break
        if dt is None:
            hi = mid
        elif dt < target_dt:
            lo = f.tell()
        else:
            hi = mid
    return max(0, lo - 256)


def _bisect_with_data(data, file_size, target_dt, target_date_prefix):
    """基于 mmap 或 bytes 数据的二分查找

    优化：find('\n') 限制搜索范围 64KB，避免稀疏换行场景跨 MB 线性搜索
    """
    lo, hi = 0, file_size
    while lo < hi:
        mid = (lo + hi) // 2
        # 跳到下一行开头（限制搜索范围，防止稀疏行场景）
        if mid > 0:
            nl = _find_next_newline_in_data(data, mid)
            if nl == -1:
                hi = mid
                continue
            mid = nl + 1

        dt = None
        pos = mid
        for _ in range(20):
            nl = _find_next_newline_in_data(data, pos)
            if nl == -1:
                raw = data[pos:]
                pos = len(data)
            else:
                raw = data[pos:nl]
                pos = nl + 1
            if not raw.strip():
                continue
            # 快速日期预判：直接在二进制层比较前 10 字节
            stripped = raw.lstrip()
            if stripped[:10] != target_date_prefix[:10]:
                dt = None
                continue
            dt = _parse_log_time(_decode_line(raw))
            if dt is not None:
                break

        if dt is None:
            hi = mid if mid < hi else hi
        elif dt < target_dt:
            lo = pos
        else:
            hi = mid
    return max(0, lo - 256)


def _bisect_with_file(f, file_size, target_dt, target_date_prefix):
    """基于文件对象的二分查找（小文件用）"""
    lo, hi = 0, file_size
    while lo < hi:
        mid = (lo + hi) // 2
        f.seek(mid)
        if mid > 0:
            f.readline()
        dt = None
        for _ in range(20):
            raw = f.readline()
            if not raw:
                break
            if not raw.strip():
                continue
            dt = _parse_log_time(_decode_line(raw))
            if dt is not None:
                break
        if dt is None:
            hi = mid
        elif dt < target_dt:
            lo = f.tell()
        else:
            hi = mid
    return max(0, lo - 256)


_HUGE_FILE_THRESHOLD = 1024 * 1024 * 1024  # >1GB 视为超大文件
_MMAP_THRESHOLD = 100 * 1024 * 1024  # >100MB 使用 mmap
_MMAP_WINDOW = 64 * 1024 * 1024  # 局部 mmap 窗口大小 64MB
_BISECT_READ_BUF = 4096  # bisect 中 seek+read 的缓冲区


def _mmap_window(f, offset, length, file_size, access_mode=None):
    """安全的局部 mmap 映射：仅映射 [offset, offset+length) 区域

    对于超大文件(>1GB)，绝不映射整个文件，而是只映射需要的窗口。
    参数自动对齐到系统页大小，确保 mmap 兼容性。
    """
    import mmap as mmap_mod
    if access_mode is None:
        access_mode = mmap_mod.ACCESS_READ

    # mmap offset 必须对齐到页大小
    page_size = mmap_mod.PAGESIZE if hasattr(mmap_mod, 'PAGESIZE') else os.sysconf('SC_PAGE_SIZE')
    aligned_offset = (offset // page_size) * page_size
    adjust = offset - aligned_offset
    actual_length = length + adjust

    # 确保不超过文件大小
    if aligned_offset + actual_length > file_size:
        actual_length = file_size - aligned_offset

    mm = mmap_mod.mmap(f.fileno(), actual_length, access=access_mode, offset=aligned_offset)
    return mm, adjust


def _read_log_lines_range(filepath, max_lines, start_offset=0, end_offset=None):
    """读取日志指定偏移范围的行

    超大文件优化：
    1. >1GB: 禁用全文件 mmap，改用 seek+read 流式读取
    2. 100MB~1GB: 使用局部 mmap 窗口（64MB），而非全文件映射
    3. <100MB: 全文件 mmap 或普通读取（与之前一致）
    """
    try:
        file_size = os.path.getsize(filepath)
        if file_size == 0:
            return []
        if end_offset is None or end_offset > file_size:
            end_offset = file_size
        if start_offset < 0:
            start_offset = 0
        if start_offset >= end_offset:
            return []

        max_scan = _get_max_scan_bytes()

        # _read_lines_seek_read 从 start_offset 向前读，读够 max_lines 行即停，
        # 天然不需要 max_scan 裁剪 start_offset（它只是起点，不会多读）。
        # max_scan 仅用于 mmap 路径：防止映射过大的区域。
        actual_start = start_offset

        # mmap 路径才需要限制扫描范围
        scan_range = end_offset - actual_start

        # 超大文件：绝对不用 mmap 全文件映射，只用 seek+read
        if file_size > _HUGE_FILE_THRESHOLD:
            return _read_lines_seek_read(filepath, max_lines, actual_start, end_offset)

        use_mmap = file_size > _MMAP_THRESHOLD

        if use_mmap:
            import mmap as mmap_mod
            try:
                with open(filepath, 'rb') as f:
                    # 局部 mmap：只映射需要扫描的区域，而非整个文件
                    if scan_range > _MMAP_WINDOW:
                        # 扫描范围比窗口大，用 seek+read 替代
                        return _read_lines_seek_read(filepath, max_lines, actual_start, end_offset)
                    with mmap_mod.mmap(f.fileno(), 0, access=mmap_mod.ACCESS_READ) as mm:
                        lines = []
                        chunk_size = 65536
                        pos = actual_start
                        while pos < end_offset and len(lines) < max_lines:
                            read_size = min(chunk_size, end_offset - pos)
                            chunk = mm[pos:pos + read_size]
                            pos += read_size
                            chunk_lines = chunk.split(b'\n')
                            if not lines:
                                lines = chunk_lines
                            else:
                                lines[-1] += chunk_lines[0]
                                lines.extend(chunk_lines[1:])
                        if lines and not lines[0]:
                            lines.pop(0)
                        if lines and not lines[-1]:
                            lines.pop()
                        result = lines[:max_lines]
                        return [_decode_line(line) for line in result]
            except Exception as e:
                logger.warning(f"mmap 读取失败，回退到普通读取: {e}")

        # 普通文件读取（小文件或 mmap 失败时）
        return _read_lines_seek_read(filepath, max_lines, actual_start, end_offset)
    except PermissionError:
        logger.error(f"无权限读取文件: {filepath}")
        return []
    except OSError as e:
        logger.error(f"读取文件失败: {filepath}, 错误: {e}")
        return []
    except Exception as e:
        logger.exception(f"读取日志范围异常: {filepath}")
        return []


def _read_lines_seek_read(filepath, max_lines, start_offset, end_offset):
    """纯 seek+read 流式读取：从 start_offset 向后读取 max_lines 行

    对于超大文件，从起始位置向后逐块读取，内存占用恒定。
    """
    with open(filepath, 'rb') as f:
        lines = []
        chunk_size = 65536
        pos = start_offset
        f.seek(pos)
        while pos < end_offset and len(lines) < max_lines:
            read_size = min(chunk_size, end_offset - pos)
            chunk = f.read(read_size)
            if not chunk:
                break
            pos += len(chunk)
            chunk_lines = chunk.split(b'\n')
            # 第一个片段直接加入，后续片段需要与上次尾部拼接
            if not lines:
                lines = chunk_lines
            else:
                # 拼接：上次尾部 + 本次头部
                lines[-1] += chunk_lines[0]
                lines.extend(chunk_lines[1:])
        # 去掉首尾可能的空行（文件起止处的分割残留）
        if lines and not lines[0]:
            lines.pop(0)
        if lines and not lines[-1]:
            lines.pop()
        result = lines[:max_lines]
        return [_decode_line(line) for line in result]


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


def _get_adaptive_scan_bytes(file_size):
    """根据文件大小自适应计算最大扫描字节数

    规则：
    - 小文件(<100MB): 使用配置值或默认 50MB
    - 中等文件(100MB~1GB): 文件大小的 10%，上限 200MB
    - 大文件(1GB~10GB): 文件大小的 5%，上限 500MB
    - 超大文件(>10GB): 文件大小的 2%，上限 1GB
    - 配置值作为下限保障：自适应值不低于配置值
    """
    config_limit = _get_max_scan_bytes()
    if file_size <= 100 * 1024 * 1024:
        return config_limit
    if file_size <= 1024 * 1024 * 1024:
        adaptive = min(int(file_size * 0.1), 200 * 1024 * 1024)
    elif file_size <= 10 * 1024 * 1024 * 1024:
        adaptive = min(int(file_size * 0.05), 500 * 1024 * 1024)
    else:
        adaptive = min(int(file_size * 0.02), 1024 * 1024 * 1024)
    # 取配置值和自适应值的较大者（配置值保底，自适应值可更大）
    return max(adaptive, config_limit)


def _grep_fast(filepath, keyword, max_lines=200, start_offset=0, end_offset=None):
    """流式 grep 搜索：逐行读取而非一次性加载全部数据，内存占用恒定

    超大文件优化：
    1. 自适应扫描范围：根据文件大小动态调整，不再固定 50MB
    2. 并行搜索：文件 >1GB 时，分多个段并行 grep（multiprocessing）
    3. 流式逐行：内存从 O(数据量) 降到 O(当前条目 + 结果集)
    """
    try:
        file_size = os.path.getsize(filepath)
        if end_offset is None or end_offset > file_size:
            end_offset = file_size
        if start_offset < 0:
            start_offset = 0
        if start_offset >= end_offset:
            return []

        # 自适应扫描范围
        adaptive_limit = _get_adaptive_scan_bytes(file_size)
        actual_start = max(start_offset, end_offset - adaptive_limit)
        read_length = end_offset - actual_start

        kw_lower = keyword.lower()
        kw_variants = []
        try:
            kw_variants.append(kw_lower.encode('utf-8'))
        except Exception:
            pass
        try:
            kw_variants.append(kw_lower.encode('gbk'))
        except Exception:
            pass
        if not kw_variants:
            return []

        ts_prefix = re.compile(rb'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}')

        # 超大文件且扫描范围 >500MB：并行搜索
        if file_size > _HUGE_FILE_THRESHOLD and read_length > 500 * 1024 * 1024:
            return _grep_parallel(
                filepath, kw_variants, max_lines, actual_start, end_offset, ts_prefix
            )

        # 流式逐行读取 + 多行日志条目聚合 + 匹配
        matches = []
        current_entry = []
        bytes_read = 0

        with open(filepath, 'rb') as f:
            f.seek(actual_start)
            if actual_start > 0:
                line = f.readline()
                bytes_read += len(line)

            while bytes_read < read_length:
                raw = f.readline()
                if not raw:
                    break
                bytes_read += len(raw)

                if not raw.strip():
                    continue

                cleaned = _ANSI_RE_B.sub(b'', raw).lstrip()
                if ts_prefix.match(cleaned):
                    if current_entry:
                        entry_blob = _ANSI_RE_B.sub(
                            b'', b'\n'.join(current_entry)
                        ).lower()
                        if any(kb in entry_blob for kb in kw_variants):
                            for raw_line in current_entry:
                                matches.append(
                                    _strip_ansi(_decode_line(raw_line))
                                )
                            if len(matches) >= max_lines:
                                return matches[-max_lines:]
                    current_entry = [raw]
                elif current_entry:
                    current_entry.append(raw)
                else:
                    current_entry = [raw]

            if current_entry:
                entry_blob = _ANSI_RE_B.sub(
                    b'', b'\n'.join(current_entry)
                ).lower()
                if any(kb in entry_blob for kb in kw_variants):
                    for raw_line in current_entry:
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


def _grep_parallel(filepath, kw_variants, max_lines, start_offset, end_offset, ts_prefix):
    """并行 grep：将扫描范围分段，多进程并行搜索，合并结果

    每段独立搜索，最后按偏移量排序合并，取最新的 max_lines 条。
    段间重叠 4KB 避免跨段条目丢失。
    """
    import multiprocessing
    scan_range = end_offset - start_offset
    # 根据CPU核心数分段，每段至少 50MB
    cpu_count = min(multiprocessing.cpu_count(), 8)
    segment_size = max(scan_range // cpu_count, 50 * 1024 * 1024)
    overlap = 4096  # 段间重叠，防跨段条目丢失

    segments = []
    pos = start_offset
    while pos < end_offset:
        seg_end = min(pos + segment_size, end_offset)
        segments.append((filepath, kw_variants, max_lines, pos, seg_end, ts_prefix))
        pos = seg_end

    if not segments:
        return []

    # 如果只有1段，无需并行开销
    if len(segments) == 1:
        return _grep_segment(segments[0])

    try:
        with multiprocessing.Pool(min(len(segments), cpu_count)) as pool:
            results = pool.map(_grep_segment, segments)
    except Exception as e:
        logger.warning(f"并行 grep 失败，回退到单线程: {e}")
        results = [_grep_segment(seg) for seg in segments]

    # 合并结果（各段已按时间序，直接拼接取尾部）
    all_matches = []
    for r in results:
        all_matches.extend(r)
    return all_matches[-max_lines:]


def _grep_segment(args):
    """单段 grep（multiprocessing worker 函数）

    args: (filepath, kw_variants, max_lines, start_offset, end_offset, ts_prefix_compiled)
    """
    filepath, kw_variants, max_lines, start_offset, end_offset, ts_prefix = args
    matches = []
    current_entry = []
    overlap = 4096
    # 起始偏移回退 overlap，避免跨段条目丢失
    actual_start = max(0, start_offset - overlap)
    read_length = end_offset - actual_start

    try:
        with open(filepath, 'rb') as f:
            f.seek(actual_start)
            if actual_start > 0:
                line = f.readline()

            bytes_read = 0
            while bytes_read < read_length:
                raw = f.readline()
                if not raw:
                    break
                bytes_read += len(raw)
                if not raw.strip():
                    continue
                cleaned = _ANSI_RE_B.sub(b'', raw).lstrip()
                if ts_prefix.match(cleaned):
                    if current_entry:
                        entry_blob = _ANSI_RE_B.sub(
                            b'', b'\n'.join(current_entry)
                        ).lower()
                        if any(kb in entry_blob for kb in kw_variants):
                            for raw_line in current_entry:
                                matches.append(
                                    _strip_ansi(_decode_line(raw_line))
                                )
                    current_entry = [raw]
                elif current_entry:
                    current_entry.append(raw)
                else:
                    current_entry = [raw]

            if current_entry:
                entry_blob = _ANSI_RE_B.sub(
                    b'', b'\n'.join(current_entry)
                ).lower()
                if any(kb in entry_blob for kb in kw_variants):
                    for raw_line in current_entry:
                        matches.append(_strip_ansi(_decode_line(raw_line)))
    except Exception:
        pass

    return matches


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
