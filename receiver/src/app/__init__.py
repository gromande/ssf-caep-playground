from flask import Flask
import os

def create_app():
    app = Flask(__name__)
    app.secret_key = os.environ.get("SESSION_SECRET")
    with app.app_context():
        from . import server
    return app