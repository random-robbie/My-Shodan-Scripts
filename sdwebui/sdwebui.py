#!/usr/bin/env python3
#
# sdwebui.py
# Search SHODAN for AUTOMATIC1111 stable-diffusion-webui instances
# (default port 7860). An exposed instance answers the /sdapi/v1 API
# unauthenticated — the model list, the full configuration and free
# image generation on the host's GPU.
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
SEARCH_FOR = 'http.html:"stable-diffusion-webui" port:7860'
MODELS_PATH = "/sdapi/v1/sd-models"
CFG_DIR = "cfg"
session = requests.Session()


def check_models(ip, port):
    """Check whether the SD WebUI model list is served without a key."""
    print("[*] Testing: " + ip + " on Port: " + port + "[*]\n")
    try:
        url = "http://" + ip + ":" + port + MODELS_PATH
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
            "Connection": "close",
            "Accept": "application/json",
        }
        response = session.get(url, headers=headers, timeout=15, verify=False)
        if response.status_code == 200 and '"model_name"' in response.text:
            with open_output(os.path.join(CFG_DIR, ip + "-sdwebui.json"), "a") as fh:
                fh.write(response.text + "\n")
            print("[*] Open SD WebUI server Whooops.. [*]\n")
        else:
            print("[*] SD WebUI requires authentication. [*]\n")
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
