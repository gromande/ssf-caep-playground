import json
from os import environ as env
from urllib.parse import quote_plus, urlencode
from functools import wraps
import requests

from dotenv import find_dotenv, load_dotenv
import jwt
from jwt import PyJWKClient
from flask import (
    Flask,
    session,
    redirect,
    url_for,
    request,
    jsonify,
    make_response,
    render_template,
    flash,
    current_app as app
)

ENV_FILE = find_dotenv()
if ENV_FILE:
    load_dotenv(ENV_FILE)

AUTH0_DOMAIN = env.get("AUTH0_DOMAIN")
AUTH0_CLIENT_ID = env.get("AUTH0_CLIENT_ID")
AUTH0_CLIENT_SECRET = env.get("AUTH0_CLIENT_SECRET")
AUTH0_CALLBACK_URL = env.get("AUTH0_CALLBACK_URL")
AUTH0_AUDIENCE = env.get("AUTH0_AUDIENCE")
BASE_URL = env.get("BASE_URL", "http://localhost:5000")


@app.route("/me")
def me():
    return "Hello World!"