#!/usr/bin/env python
# -*- coding: utf-8 -*-
import os
import sys

# 添加项目路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from funboost_log_viewer import create_app
from funboost_log_viewer.config import ConfigManager


if __name__ == '__main__':
    config = ConfigManager()
    app = create_app()
    app.run(
        host=config.get('host', '0.0.0.0'),
        port=config.get('port', 5999),
        debug=False
    )
