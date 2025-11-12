# SSF-CAEP Playground

A CAEP (Continuous Authentication and Authorization Protocol) receiver test implementation that integrates with a CAEP transmitter service (https://caep.dev) to receive and process real-time security event notifications.

This receiver follows the RFC 8936 polling delivery method for Secure Streams Format (SSF) events and handles critical security events such as:

- Session revocation
- Credential changes
- Device compliance changes
- Token claims changes
- Assurance level changes

## Quick Start

### Prerequisites

- Python 3.12+
- pip

### Installation

1. Clone the repository and navigate to the project directory:

```bash
cd receiver
```

2. Create a Python virtual environment:

```bash
python3 -m venv .venv
```

3. Activate the virtual environment:

On macOS/Linux:
```bash
source .venv/bin/activate
```

On Windows:
```bash
.venv\Scripts\activate
```

4. Install dependencies:

```bash
pip install -r src/requirements.txt
```

### Running the Application

Start the Flask development server in debug mode:

```bash
flask --app run.py --debug run
```

The application will start on `http://0.0.0.0:5000` by default.

To run on a different port, set the `PORT` environment variable:

```bash
PORT=8000 flask --app run.py --debug run
```

## Configuration

The application requires environment variables in a `.env` file. See `.env` for required configuration:

- `CAEP_RECEIVER_ACCESS_TOKEN` - JWT token for authentication with the CAEP transmitter
- `CAEP_TRANSMITTER_SSF_CONFIG` - URL to fetch SSF configuration metadata
- `CAEP_RECEIVER_STREAM_ID` - Unique identifier for this receiver's stream
- `CAEP_TRANSMITTER_POLL_ENDPOINT` - Endpoint to poll for security events

## API Endpoints

- `GET /me` - Health check endpoint
- `GET /poll` - Poll for security events from the transmitter
  - Query parameter: `ack` (default: false) - If true, acknowledges received events
- `GET /verify` - Request a verification event from the transmitter
