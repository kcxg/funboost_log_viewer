# -*- coding: utf-8 -*-
import os
import warnings

from flask import Flask
from .routes import log_bp


def create_app(config_path=None):
    app = Flask(__name__,
                template_folder='templates',
                static_folder='static')

    # 从配置文件读取 SECRET_KEY，而非硬编码
    from .config import ConfigManager
    config = ConfigManager(config_path)
    secret = config.get('secret_key', '')
    if not secret or secret == 'change-me-in-production':
        secret = os.urandom(24).hex()
        warnings.warn(
            '【安全警告】请在 config.json 中设置唯一的 secret_key，'
            '当前使用随机生成值，每次重启后会变化导致 session 失效！'
        )
    app.config['SECRET_KEY'] = secret

    app.register_blueprint(log_bp)

    return app
