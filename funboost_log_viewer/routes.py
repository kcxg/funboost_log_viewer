# -*- coding: utf-8 -*-
import datetime
import json
import logging
import os
import time

from flask import Blueprint, request, jsonify, Response

from .config import ConfigManager
from .service import (
    _is_sensitive, _is_subpath, _validate_file, _validate_folder_access,
    _decode_line, _strip_ansi, _parse_log_time, _parse_dt,
    _bisect_log_offset, _read_log_lines_range, _read_log_tail, _grep_fast,
    _format_size
)
from .web_helper import LOG_STREAM_MAX_SECONDS

log_bp = Blueprint('log_viewer', __name__)
logger = logging.getLogger(__name__)


def _safe_int(value, default, min_val=0, max_val=None):
    """安全地将请求参数转为整数，带边界校验"""
    try:
        v = int(value)
        v = max(min_val, v)
        if max_val is not None:
            v = min(max_val, v)
        return v
    except (ValueError, TypeError):
        return default


@log_bp.route('/logview/folders', methods=['GET'])
def list_folders():
    config = ConfigManager()
    folders = config.get_folders()
    result = []
    for f in sorted(folders):
        exists = os.path.isdir(f)
        result.append({'path': f, 'exists': exists})
    return jsonify({'succ': True, 'data': result})


@log_bp.route('/logview/folders/add', methods=['POST'])
def add_folder():
    data = request.get_json(force=True)
    path = data.get('path', '').strip()
    if not path:
        return jsonify({'succ': False, 'msg': '路径不能为空'})
    if not os.path.isabs(path):
        return jsonify({'succ': False, 'msg': '请输入绝对路径'})
    if _is_sensitive(path):
        logger.warning(f"尝试添加敏感目录: {path}")
        return jsonify({'succ': False, 'msg': '不允许添加系统敏感目录'})
    if not os.path.isdir(path):
        return jsonify({'succ': False, 'msg': f'目录不存在: {path}'})

    config = ConfigManager()
    config.add_folder(path)
    logger.info(f"添加日志目录: {path}")
    return jsonify({'succ': True, 'msg': '添加成功'})


@log_bp.route('/logview/folders/remove', methods=['POST'])
def remove_folder():
    data = request.get_json(force=True)
    path = data.get('path', '').strip()
    config = ConfigManager()
    config.remove_folder(path)
    return jsonify({'succ': True, 'msg': '已移除'})


@log_bp.route('/logview/files', methods=['GET'])
def list_files():
    folder = request.args.get('folder', '').strip()
    search = request.args.get('search', '').strip()
    sort_by = request.args.get('sort', 'mtime')
    sort_order = request.args.get('order', 'desc')
    offset = _safe_int(request.args.get('offset'), 0, min_val=0)
    limit = _safe_int(request.args.get('limit'), 100, min_val=1, max_val=1000)

    if not folder:
        return jsonify({'succ': False, 'msg': '请指定文件夹路径'})
    if not os.path.isabs(folder):
        return jsonify({'succ': False, 'msg': '请使用绝对路径'})

    if not _validate_folder_access(folder):
        return jsonify({'succ': False, 'msg': '无权访问该目录'})

    real_folder = os.path.realpath(folder)
    if not os.path.isdir(real_folder):
        return jsonify({'succ': False, 'msg': '目录不存在'})

    search_lower = search.lower() if search else ''
    entries = []
    try:
        # 使用 os.scandir 替代 os.listdir + os.stat
        # 优势: DirEntry 自带 stat 缓存，无需额外系统调用
        #       在大目录(万级文件)中性能提升 2-5 倍
        with os.scandir(real_folder) as it:
            for entry in it:
                name = entry.name
                if search_lower and search_lower not in name.lower():
                    continue
                try:
                    stat = entry.stat()
                    is_dir = entry.is_dir(follow_symlinks=False)
                    ext = os.path.splitext(name)[1].lower() if not is_dir else ''
                    entries.append({
                        'name': name,
                        'path': entry.path,
                        'is_dir': is_dir,
                        'size': stat.st_size if not is_dir else 0,
                        'size_str': _format_size(stat.st_size) if not is_dir else '-',
                        'mtime': stat.st_mtime,
                        'mtime_str': datetime.datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S'),
                        'ctime': stat.st_ctime,
                        'ctime_str': datetime.datetime.fromtimestamp(stat.st_ctime).strftime('%Y-%m-%d %H:%M:%S'),
                        'ext': ext,
                    })
                except OSError:
                    continue
    except PermissionError:
        return jsonify({'succ': False, 'msg': '无权限读取该目录'})

    reverse = sort_order == 'desc'
    if sort_by == 'size':
        entries.sort(key=lambda e: (not e['is_dir'], e['size']), reverse=reverse)
    elif sort_by == 'mtime':
        entries.sort(key=lambda e: (not e['is_dir'], e['mtime']), reverse=reverse)
    elif sort_by == 'ctime':
        entries.sort(key=lambda e: (not e['is_dir'], e['ctime']), reverse=reverse)
    elif sort_by == 'ext':
        entries.sort(key=lambda e: (not e['is_dir'], e['ext'], e['name'].lower()), reverse=reverse)
    else:
        entries.sort(key=lambda e: (not e['is_dir'], e['name'].lower()), reverse=reverse)

    total = len(entries)
    paginated = entries[offset:offset + limit]

    return jsonify({'succ': True, 'data': paginated, 'folder': real_folder, 'total': total})


@log_bp.route('/logview/content', methods=['GET'])
def read_content():
    filepath = request.args.get('file', '').strip()
    keyword = request.args.get('keyword', '').strip()
    time_start = request.args.get('time_start', '').strip()
    time_end = request.args.get('time_end', '').strip()
    max_lines = _safe_int(request.args.get('lines'), 200, min_val=1, max_val=5000)

    if not filepath:
        return jsonify({'succ': False, 'msg': '请指定文件路径'})
    if not _validate_file(filepath):
        return jsonify({'succ': False, 'msg': '无权访问该文件'})
    if not os.path.isfile(filepath):
        return jsonify({'succ': False, 'msg': '文件不存在'})

    try:
        file_stat = os.stat(filepath)
        file_size = file_stat.st_size
        file_mtime = datetime.datetime.fromtimestamp(file_stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S')
    except OSError:
        return jsonify({'succ': False, 'msg': '无法读取文件信息'})

    dt_start = _parse_dt(time_start)
    dt_end = _parse_dt(time_end)

    start_off = 0
    end_off = file_size

    if dt_start:
        start_off = _bisect_log_offset(filepath, dt_start)
    if dt_end:
        end_off = _bisect_log_offset(filepath, dt_end + datetime.timedelta(seconds=1))

    if start_off >= end_off and (dt_start or dt_end):
        return jsonify({
            'succ': True, 'data': [], 'total': 0,
            'file_size': file_size, 'file_size_str': _format_size(file_size),
            'file_mtime': file_mtime,
        })

    if keyword:
        result_lines = _grep_fast(filepath, keyword, max_lines, start_off, end_off)
        return jsonify({
            'succ': True,
            'data': result_lines,
            'total': len(result_lines),
            'file_size': file_size,
            'file_size_str': _format_size(file_size),
            'file_mtime': file_mtime,
        })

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

    return jsonify({
        'succ': True,
        'data': result_lines,
        'total': len(result_lines),
        'file_size': file_size,
        'file_size_str': _format_size(file_size),
        'file_mtime': file_mtime,
    })


@log_bp.route('/logview/stream', methods=['GET'])
def log_stream():
    """SSE 端点：实时推送日志新增内容（类似 tail -f）"""
    filepath = request.args.get('file', '').strip()

    if not filepath or not _validate_file(filepath):
        return Response('data: {"error": "无权访问"}\n\n',
                        mimetype='text/event-stream', status=403)
    if not os.path.isfile(filepath):
        return Response('data: {"error": "文件不存在"}\n\n',
                        mimetype='text/event-stream', status=404)

    def generate():
        f = None
        deadline = time.time() + LOG_STREAM_MAX_SECONDS
        try:
            f = open(filepath, 'rb')
            f.seek(0, 2)
            last_pos = f.tell()
            idle_ticks = 0

            while time.time() < deadline:
                try:
                    cur_size = os.path.getsize(filepath)
                except OSError:
                    time.sleep(1)
                    continue

                if cur_size < last_pos:
                    last_pos = 0
                    yield f'data: {json.dumps({"event": "truncated"})}\n\n'

                if cur_size > last_pos:
                    # 分块读取，防止单次读取过大数据（日志爆发时可能几十MB）
                    SSE_READ_CHUNK = 1024 * 1024  # 每次最多读 1MB
                    while cur_size > last_pos:
                        read_size = min(SSE_READ_CHUNK, cur_size - last_pos)
                        f.seek(last_pos)
                        new_data = f.read(read_size)
                        last_pos += read_size
                        for raw_line in new_data.split(b'\n'):
                            if raw_line.strip():
                                text = _strip_ansi(_decode_line(raw_line))
                                yield f'data: {json.dumps({"line": text})}\n\n'
                    idle_ticks = 0
                else:
                    idle_ticks += 1
                    if idle_ticks >= 30:
                        yield ': heartbeat\n\n'
                        idle_ticks = 0

                time.sleep(0.5)
            _m = max(1, LOG_STREAM_MAX_SECONDS // 60)
            yield (
                'data: '
                + json.dumps({
                    'event': 'timeout',
                    'msg': f'已持续实时推送 {_m} 分钟，已自动停止。需要请再次开启实时。',
                }, ensure_ascii=False)
                + '\n\n'
            )
        except GeneratorExit:
            pass
        finally:
            if f:
                f.close()

    return Response(
        generate(),
        mimetype='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no',
            'Connection': 'keep-alive',
        },
    )


@log_bp.route('/logview/file_info', methods=['GET'])
def file_info():
    filepath = request.args.get('file', '').strip()
    if not filepath or not _validate_file(filepath):
        return jsonify({'succ': False, 'msg': '无权访问'})
    if not os.path.isfile(filepath):
        return jsonify({'succ': False, 'msg': '文件不存在'})
    try:
        stat = os.stat(filepath)
        return jsonify({
            'succ': True,
            'data': {
                'path': filepath,
                'name': os.path.basename(filepath),
                'size': stat.st_size,
                'size_str': _format_size(stat.st_size),
                'mtime': stat.st_mtime,
                'mtime_str': datetime.datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S'),
            }
        })
    except OSError as e:
        return jsonify({'succ': False, 'msg': str(e)})


@log_bp.route('/logview', methods=['GET'])
def index():
    """日志查看器前端页面"""
    from flask import render_template
    return render_template('log_viewer.html')
