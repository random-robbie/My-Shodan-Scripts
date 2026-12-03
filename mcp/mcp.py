#!/usr/bin/env python3
#
# mcp.py
# Search SHODAN for Model Context Protocol (MCP) server endpoints. An MCP
# server answering GET /mcp with a text/event-stream is an open transport,
# and 405/406 answers identify the endpoint even when sessions are
# required — the JSON-RPC surface (tools, resources, prompts) lives there.
#
# Author: random_robbie

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import get_api_key, http_url, open_output

# Optionally hardcode your Shodan API key here, or leave empty to use $SHODAN_API_KEY
API_KEY = ""

import shodan
import requests

# Configuration
SEARCH_FOR = 'http.html:"Model Context Protocol"'
MCP_PATHS = ("/mcp", "/sse")
CFG_DIR = "cfg"
session = requests.Session()


def check_mcp(ip, port):
    """Check whether an MCP transport answers at /mcp or /sse."""
    print("[*] Testing: " + ip + " on Port: " + port + "[*]\n")
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
        "Connection": "close",
        "Accept": "application/json, text/event-stream",
    }
    try:
        for path in MCP_PATHS:
            url = http_url(ip, port) + path
            # stream=True: only headers are read — never leaves an SSE stream open.
            response = session.get(url, headers=headers, stream=True, timeout=15, verify=False)
            ctype = response.headers.get("Content-Type", "")
            if response.status_code == 200 and "text/event-stream" in ctype:
                with open_output(os.path.join(CFG_DIR, ip + "-mcp.json"), "a") as fh:
                    fh.write(json.dumps({"transport": path, "status": 200, "content_type": ctype}) + "\n")
                print("[*] Open MCP transport (SSE) Whooops.. [*]\n")
                response.close()
                return
            if response.status_code in (405, 406):
                with open_output(os.path.join(CFG_DIR, ip + "-mcp.json"), "a") as fh:
                    fh.write(json.dumps({"transport": path, "status": response.status_code}) + "\n")
                print("[*] MCP transport present Whooops.. [*]\n")
                response.close()
                return
            response.close()
        print("[*] No MCP transport found. [*]\n")
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        print(e)
        print("[*] Nothing Found on IP:" + ip + " [*]\n")


def main():
    api = shodan.Shodan(get_api_key(API_KEY))
    result = api.search(SEARCH_FOR)
    for service in result["matches"]:
        check_mcp(service["ip_str"], str(service["port"]))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        sys.exit("Error: %s" % e)
