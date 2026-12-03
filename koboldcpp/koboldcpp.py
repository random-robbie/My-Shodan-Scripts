#!/usr/bin/env python3
#
# koboldcpp.py
# Search SHODAN for KoboldCpp / KoboldAI inference servers (the GGUF
# front-end, default port 5001). An exposed instance serves the model list
# without credentials, revealing the local model filenames and, through the
# OpenAI-compatible API, free completion generation on the host's GPU.
#
# Author: random_robbie

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import get_api_key, open_output

# Optionally hardcode your Shodan API key here, or leave empty to use $SHODAN_API_KEY
API_KEY = ""

import shodan
import requests

# Configuration
SEARCH_FOR = 'http.title:"KoboldAI"'
MODELS_PATH = "/v1/models"
KOBOLD_PATH = "/api/v1/model"
CFG_DIR = "cfg"
session = requests.Session()


def check_models(ip, port):
    """Check whether the KoboldCpp model list is served without credentials."""
    print("[*] Testing: " + ip + " on Port: " + port + "[*]\n")
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
        "Connection": "close",
        "Accept": "application/json",
    }
    try:
        url = "http://" + ip + ":" + port + MODELS_PATH
        response = session.get(url, headers=headers, timeout=15, verify=False)
        if response.status_code == 200 and '"object"' in response.text:
            with open_output(os.path.join(CFG_DIR, ip + "-koboldcpp.json"), "a") as fh:
                fh.write(response.text + "\n")
            print("[*] Open KoboldCpp server Whooops.. [*]\n")
            return
        # Fall back to the KoboldAI API model endpoint.
        url = "http://" + ip + ":" + port + KOBOLD_PATH
        response = session.get(url, headers=headers, timeout=15, verify=False)
        if response.status_code == 200 and '"result"' in response.text:
            with open_output(os.path.join(CFG_DIR, ip + "-koboldcpp.json"), "a") as fh:
                fh.write(response.text + "\n")
            print("[*] Open KoboldCpp server Whooops.. [*]\n")
        else:
            print("[*] KoboldCpp requires credentials. [*]\n")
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
