#!/usr/bin/env python3
#
# gradio.py
# Search SHODAN for Gradio apps by the standard Gradio favicon hash.
# Every Gradio app serves /config unauthenticated, which lists the app's
# components, function signatures and parameters — enough to drive the
# app's functions through its queue API.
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
SEARCH_FOR = 'http.favicon.hash:945408572'
CONFIG_PATH = "/config"
CFG_DIR = "cfg"
session = requests.Session()


def check_config(ip, port):
    """Check whether the Gradio app config is served without a key."""
    print("[*] Testing: " + ip + " on Port: " + port + "[*]\n")
    try:
        url = "http://" + ip + ":" + port + CONFIG_PATH
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
            "Connection": "close",
            "Accept": "application/json",
        }
        response = session.get(url, headers=headers, timeout=15, verify=False)
        if response.status_code == 200 and '"components"' in response.text:
            with open_output(os.path.join(CFG_DIR, ip + "-gradio.json"), "a") as fh:
                fh.write(response.text + "\n")
            print("[*] Open Gradio app Whooops.. [*]\n")
        else:
            print("[*] Gradio config not exposed. [*]\n")
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        print(e)
        print("[*] Nothing Found on IP:" + ip + " [*]\n")


def main():
    api = shodan.Shodan(get_api_key(API_KEY))
    result = api.search(SEARCH_FOR)
    for service in result["matches"]:
        check_config(service["ip_str"], str(service["port"]))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        sys.exit("Error: %s" % e)
