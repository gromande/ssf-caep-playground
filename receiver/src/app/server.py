import json
from os import environ as env
from pathlib import Path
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

CAEP_RECEIVER_ACCESS_TOKEN = env.get("CAEP_RECEIVER_ACCESS_TOKEN")
CAEP_TRANSMITTER_SSF_CONFIG = env.get("CAEP_TRANSMITTER_SSF_CONFIG")

# Load transmitter SSF config
ssf_config_response = requests.get(CAEP_TRANSMITTER_SSF_CONFIG)
ssf_config = ssf_config_response.json()

# Load stream configuration from config file
config_file = Path(__file__).parent / "config" / "stream_config.json"
with open(config_file, "r") as f:
    stream_config = json.load(f)

# Initialize PyJWKClient for SET signature validation
jwks_client = PyJWKClient(ssf_config["jwks_uri"])

@app.route("/me")
def me():
    return "Hello World!"

@app.route("/poll")
def poll():
    # Get the 'ack' parameter from query string, default to False
    ack = request.args.get("ack", "false").lower() == "true"

    polling_response = requests.post(
        url=stream_config["delivery"]["endpoint_url"],
        json={
            # An optional integer value indicating the maximum number of events to be returned.
            # If more than the maximum number of events are available, the event transmitter
            # determines an appropriate algorithm by which to return them. If this parameter is
            # omitted, the transmitter may return any number of events.
            "maxEvents": 10,
            # An optional boolean value that indicates the transmitter should return an
            # immediate response even if fewer than maxEvents results are available
            # (short polling). The default value is false, which indicates the request is to
            # be treated as an HTTP long poll. A long polling request will always return 1 or
            # more events, unless a timeout is reached.
            "returnImmediately": True
        },
        headers={
            "Authorization": f"Bearer {CAEP_RECEIVER_ACCESS_TOKEN}"
        }
    )

    # Decode and validate each SET in the polling response
    polling_data = polling_response.json()
    decoded_sets = []

    if "sets" in polling_data:
        for set_token in polling_data["sets"].values():
            try:
                # Get the signing key from the JWKS endpoint
                signing_key = jwks_client.get_signing_key_from_jwt(set_token)

                # Decode and verify the JWT signature
                decoded_set = jwt.decode(
                    set_token,
                    signing_key.key,
                    algorithms=["RS256"],
                    audience=stream_config["aud"]
                )
                decoded_sets.append(decoded_set)
            except jwt.DecodeError as e:
                # If decoding fails, include error information
                decoded_sets.append({"error": f"Failed to decode SET: {str(e)}"})
            except jwt.InvalidSignatureError as e:
                # If signature validation fails, include error information
                decoded_sets.append({"error": f"Invalid SET signature: {str(e)}"})
            except Exception as e:
                # Catch any other errors (e.g., JWKS fetch errors)
                decoded_sets.append({"error": f"Error validating SET: {str(e)}"})

    # If ack is True and we have jtis, acknowledge the received SETs
    # Grab the jtis that we want to acknowledge from the response json in "events"
    jtis_to_ack = list(polling_data["sets"].keys())
    if ack and jtis_to_ack:
        print(jtis_to_ack)
        response = requests.post(
            url=stream_config["delivery"]["endpoint_url"],
            json={
                # An optional array of strings whose values are the jti values of successfully
                # received events that are being acknowledged. Once an event has been acknowledged,
                # the transmitter is released from any obligation to retain the event.
                "ack": jtis_to_ack,
                # The acknowledgement payload doubles in purpose as the subsequent
                # request payload. In this example, we’d like to “disconnect” from the event stream
                # at this point, so we set this value to 0, meaning 0 events will be returned.
                # If we wanted to continue receiving events, we could set this to a non-zero value.
                "maxEvents": 0,
                "returnImmediately": True,
            },
            headers={
                "Authorization": f"Bearer {CAEP_RECEIVER_ACCESS_TOKEN}"
            }
        )
        print(response.json())

    return jsonify({"sets": decoded_sets})

@app.route("/verify")
def verify():
    verification_response = requests.post(
        url=ssf_config["verification_endpoint"],
        json={
            # Indicate which stream we are requesting a verification event from.
            "stream_id": stream_config["stream_id"],
            # This optional attribute, if included, ensures that the verification event
            # generated by this request will also include the state in the event data.
            "state": "VGhpcyBpcyBhbiBleG"
        },
        headers={
            "Authorization": f"Bearer {CAEP_RECEIVER_ACCESS_TOKEN}"
        }
    )
    return jsonify({"status_code": verification_response.status_code})