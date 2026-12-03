#!/usr/bin/env python3
#
# localai.py
# Search SHODAN for LocalAI instances (the self-hosted drop-in replacement
# for the OpenAI API, default port 8080). LocalAI serves /v1/models without
# authentication by default, exposing the configured model zoo and free
# inference on the host.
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
SEARCH_FOR = '"LocalAI" port:8080'
MODELS_PATH = "/v1/models"
CFG_DIR = "cfg"
session = requests.Session()


def check_models(ip, port):
    """Check whether the LocalAI model list is served without an API key."""
    print("[*] Testing: " + ip + " on Port: " + port + "[*]\n")
    try:
        url = http_url(ip, port) + MODELS_PATH
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
            "Connection": "close",
            "Accept": "application/json",
        }
        response = session.get(url, headers=headers, timeout=15, verify=False)
        if response.status_code == 200 and '"object"' in response.text:
            with open_output(os.path.join(CFG_DIR, ip + "-localai.json"), "a") as fh:
                fh.write(response.text + "\n")
            print("[*] Open LocalAI server Whooops.. [*]\n")
        else:
            print("[*] LocalAI requires an API key. [*]\n")
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        print(e)
        print("[*] Nothing Found on IP:" + ip + " [*]\n")


def main():
    api = shodan.Shodan(get_api_key(API_KEY))
    result = api.search(SEARCH_FOR)
    for service in result["matches"]:
        check_models(service["ip_str"], str(service["port"]))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        sys.exit("Error: %s" % e)
