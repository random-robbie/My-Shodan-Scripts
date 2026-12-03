#!/usr/bin/env python3
#
# streamlit.py
# Search SHODAN for Streamlit apps (the Python dashboard framework behind
# a large share of quick AI demos). Streamlit apps carry no authentication
# by default — the /_stcore/health endpoint confirms the app is live and
# the UI itself exposes the app's data and widgets to any visitor.
#
# Author: random_robbie

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import get_api_key, http_url, open_output

# Optionally hardcode your Shodan API key here, or leave empty to use $SHODAN_API_KEY
API_KEY = ""

import shodan
import requests

# Configuration
SEARCH_FOR = 'http.title:"Streamlit"'
HEALTH_PATH = "/_stcore/health"
CFG_DIR = "cfg"
session = requests.Session()


def check_health(ip, port):
    """Check whether the Streamlit app answers its health endpoint."""
    print("[*] Testing: " + ip + " on Port: " + port + "[*]\n")
    try:
        url = http_url(ip, port) + HEALTH_PATH
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
            "Connection": "close",
        }
        response = session.get(url, headers=headers, timeout=15, verify=False)
        if response.status_code == 200 and response.text.strip() == "ok":
            with open_output(os.path.join(CFG_DIR, ip + "-streamlit.json"), "a") as fh:
                fh.write(response.text + "\n")
            print("[*] Open Streamlit app Whooops.. [*]\n")
        else:
            print("[*] Streamlit health check failed. [*]\n")
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        print(e)
        print("[*] Nothing Found on IP:" + ip + " [*]\n")


def main():
    api = shodan.Shodan(get_api_key(API_KEY))
    result = api.search(SEARCH_FOR)
    for service in result["matches"]:
        check_health(service["ip_str"], str(service["port"]))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        sys.exit("Error: %s" % e)
