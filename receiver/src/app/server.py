import json
from os import environ as env
from pathlib import Path
import requests

from dotenv import find_dotenv, load_dotenv
import jwt
from jwt import PyJWKClient
from flask import (
    request,
    jsonify,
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


def send_poll_request():
    """
    Send a polling request to the transmitter to fetch pending security events.

    Returns:
        dict: The JSON response from the transmitter containing SET tokens.
    """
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
    return polling_response.json()


def decode_sets(polling_data):
    """
    Decode and validate each Security Event Token (SET) in the polling response.

    Args:
        polling_data (dict): The JSON response from the transmitter containing SET tokens.

    Returns:
        list: A list of decoded SET payloads or error objects for failed validations.
    """
    decoded_sets = []

    if "sets" not in polling_data:
        return decoded_sets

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

    return decoded_sets


def send_poll_request_with_ack(jtis_to_ack):
    """
    Send a polling request with acknowledgment of received SETs.

    Args:
        jtis_to_ack (list): List of JWT IDs (jtis) to acknowledge.
    """
    requests.post(
        url=stream_config["delivery"]["endpoint_url"],
        json={
            # An optional array of strings whose values are the jti values of successfully
            # received events that are being acknowledged. Once an event has been acknowledged,
            # the transmitter is released from any obligation to retain the event.
            "ack": jtis_to_ack,
            # The acknowledgement payload doubles in purpose as the subsequent
            # request payload. In this example, we'd like to "disconnect" from the event stream
            # at this point, so we set this value to 0, meaning 0 events will be returned.
            # If we wanted to continue receiving events, we could set this to a non-zero value.
            "maxEvents": 0,
            "returnImmediately": True,
        },
        headers={
            "Authorization": f"Bearer {CAEP_RECEIVER_ACCESS_TOKEN}"
        }
    )


@app.route("/me")
def me():
    return "Hello World!"


@app.route("/poll")
def poll():
    # Get the 'ack' parameter from query string, default to False
    ack = request.args.get("ack", "false").lower() == "true"

    # Fetch events from the transmitter
    polling_data = send_poll_request()

    # Decode and validate each SET
    decoded_sets = decode_sets(polling_data)

    # If ack is True and we have events, acknowledge them
    if ack and "sets" in polling_data:
        jtis_to_ack = list(polling_data["sets"].keys())
        if jtis_to_ack:
            send_poll_request_with_ack(jtis_to_ack)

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