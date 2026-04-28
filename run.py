#!/usr/bin/env python
# -*- coding: utf-8 -*-
import logging
import os
import sys

# 添加项目路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# 初始化日志系统
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
# 减少 werkzeug 日志噪音
logging.getLogger('werkzeug').setLevel(logging.WARNING)

from funboost_log_viewer import create_app
from funboost_log_viewer.config import ConfigManager


if __name__ == '__main__':
    config = ConfigManager()
    app = create_app()
    logger = logging.getLogger(__name__)
    logger.info(f"启动日志查看器 - {config.get('host', '0.0.0.0')}:{config.get('port', 5999)}")
    app.run(
        host=config.get('host', '0.0.0.0'),
        port=config.get('port', 5999),
        debug=False
    )
