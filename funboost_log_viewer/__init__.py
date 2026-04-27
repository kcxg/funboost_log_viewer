# -*- coding: utf-8 -*-
from flask import Flask
from .routes import log_bp


def create_app(config_path=None):
    app = Flask(__name__,
                template_folder='templates',
                static_folder='static')

    app.config['SECRET_KEY'] = 'funboost-log-viewer-secret'

    app.register_blueprint(log_bp)

    return app
