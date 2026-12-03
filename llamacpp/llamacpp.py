#!/usr/bin/env python3
#
# llamacpp.py
# Search SHODAN for llama.cpp llama-server instances (the C/C++ inference
# server with the built-in web UI). An exposed instance answers /v1/models
# without a key, revealing the loaded model, and /props leaks the model
# file path and default generation settings.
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
SEARCH_FOR = 'http.title:"llama.cpp"'
MODELS_PATH = "/v1/models"
PROPS_PATH = "/props"
CFG_DIR = "cfg"
session = requests.Session()


def check_server(ip, port):
    """Check whether the llama.cpp server answers without authentication."""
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
            with open_output(os.path.join(CFG_DIR, ip + "-llamacpp.json"), "a") as fh:
                fh.write(response.text + "\n")
            # llama-server also leaks the model file path and default
            # generation settings via /props.
            try:
                props = session.get("http://" + ip + ":" + port + PROPS_PATH, headers=headers, timeout=15, verify=False)
                if props.status_code == 200 and "default_generation_settings" in props.text:
                    with open_output(os.path.join(CFG_DIR, ip + "-llamacpp-props.json"), "a") as fh:
                        fh.write(props.text + "\n")
            except Exception:
                pass
            print("[*] Open llama.cpp server Whooops.. [*]\n")
        else:
            print("[*] llama.cpp requires an API key. [*]\n")
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        print(e)
        print("[*] Nothing Found on IP:" + ip + " [*]\n")


def main():
    api = shodan.Shodan(get_api_key(API_KEY))
    result = api.search(SEARCH_FOR)
    for service in result["matches"]:
        check_server(service["ip_str"], str(service["port"]))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        sys.exit("Error: %s" % e)
