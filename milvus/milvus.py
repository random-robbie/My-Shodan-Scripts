#!/usr/bin/env python3
#
# milvus.py
# Search SHODAN for Milvus vector databases on the HTTP management port
# 9091. The legacy REST API answers GET /v1/vector/collections without a
# key when authentication is off, listing the vector stores behind RAG
# pipelines; /healthz confirms the HTTP port.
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
SEARCH_FOR = 'port:9091 "milvus"'
COLLECTIONS_PATH = "/v1/vector/collections"
HEALTH_PATH = "/healthz"
CFG_DIR = "cfg"
session = requests.Session()


def check_collections(ip, port):
    """Check whether the Milvus REST collections list answers without a key."""
    print("[*] Testing: " + ip + " on Port: " + port + "[*]\n")
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
        "Connection": "close",
        "Accept": "application/json",
    }
    try:
        url = "http://" + ip + ":" + port + COLLECTIONS_PATH
        response = session.get(url, headers=headers, timeout=15, verify=False)
        if response.status_code == 200 and '"collection_name"' in response.text:
            with open_output(os.path.join(CFG_DIR, ip + "-milvus.json"), "a") as fh:
                fh.write(response.text + "\n")
            print("[*] Open Milvus database Whooops.. [*]\n")
            return
        # Fall back to the health endpoint — confirms the HTTP port is live.
        url = "http://" + ip + ":" + port + HEALTH_PATH
        response = session.get(url, headers=headers, timeout=15, verify=False)
        if response.status_code == 200:
            with open_output(os.path.join(CFG_DIR, ip + "-milvus-health.json"), "a") as fh:
                fh.write(response.text + "\n")
            print("[*] Milvus HTTP port exposed (health OK), collections need a key. [*]\n")
        else:
            print("[*] Milvus requires authentication. [*]\n")
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        print(e)
        print("[*] Nothing Found on IP:" + ip + " [*]\n")


def main():
    api = shodan.Shodan(get_api_key(API_KEY))
    result = api.search(SEARCH_FOR)
    for service in result["matches"]:
        check_collections(service["ip_str"], str(service["port"]))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        sys.exit("Error: %s" % e)
