"""Shared helpers for the My-Shodan-Scripts collection.

Every script imports get_api_key() from here. Each script carries an
API_KEY constant you can hardcode your Shodan API key into; when it is left
empty the key is read from the SHODAN_API_KEY environment variable instead.

    export SHODAN_API_KEY=your-key-here
    python3 docker/docker.py
"""

import os
import sys


def get_api_key(hardcoded=""):
    """Return the Shodan API key.

    Uses the hardcoded value passed in when one is set, so a key can be baked
    into a single script; otherwise falls back to the SHODAN_API_KEY
    environment variable. Exits with a clear message when neither is present.
    """
    if hardcoded:
        return hardcoded
    key = os.environ.get("SHODAN_API_KEY")
    if not key:
        sys.exit(
            "error: hardcode the Shodan API key in this script (API_KEY = \"...\")\n"
            "or set the SHODAN_API_KEY environment variable, e.g.\n"
            "  export SHODAN_API_KEY=your-key-here"
        )
    return key


def open_output(path, mode="a"):
    """Open an output file for appending, creating parent directories as needed.

    Replaces bare open() calls so scripts no longer fail when cfg/ or
    cfg-hijacked/ does not exist yet.
    """
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    return open(path, mode)


def http_url(ip, port, path="", scheme="http"):
    """Build a URL, bracketing IPv6 literals (Shodan returns them bare)."""
    host = f"[{ip}]" if ":" in str(ip) else str(ip)
    return f"{scheme}://{host}:{port}{path}"
