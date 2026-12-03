#!/usr/bin/env python3
#
# comfyui.py
# Search SHODAN for ComfyUI image-generation workflow servers (default
# port 8188). An exposed instance answers /system_stats unauthenticated —
# version, OS and GPU info — and its queue API lets anyone submit
# generation jobs to the host's GPU.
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
SEARCH_FOR = 'http.title:"ComfyUI"'
STATS_PATH = "/system_stats"
CFG_DIR = "cfg"
session = requests.Session()


def check_stats(ip, port):
    """Check whether the ComfyUI system stats API answers without a key."""
    print("[*] Testing: " + ip + " on Port: " + port + "[*]\n")
    try:
        url = http_url(ip, port) + STATS_PATH
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
            "Connection": "close",
            "Accept": "application/json",
        }
        response = session.get(url, headers=headers, timeout=15, verify=False)
        if response.status_code == 200 and ("comfyui_version" in response.text or "devices" in response.text):
            with open_output(os.path.join(CFG_DIR, ip + "-comfyui.json"), "a") as fh:
                fh.write(response.text + "\n")
            print("[*] Open ComfyUI server Whooops.. [*]\n")
        else:
            print("[*] ComfyUI requires authentication. [*]\n")
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        print(e)
        print("[*] Nothing Found on IP:" + ip + " [*]\n")


def main():
    api = shodan.Shodan(get_api_key(API_KEY))
    result = api.search(SEARCH_FOR)
    for service in result["matches"]:
        check_stats(service["ip_str"], str(service["port"]))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        sys.exit("Error: %s" % e)
