# My-Shodan-Scripts

A collection of Python 3 scripts for searching Shodan and then probing the results. Every script reads the Shodan API key from the `SHODAN_API_KEY` environment variable — set it once and run any script, no editing required. Most scripts take no command-line arguments: they query Shodan, check each result, and save findings to text files in a `cfg` (or similar) directory within the script's folder. Output directories are created automatically when missing.

Requires Python 3 with the `shodan` and `requests` libraries:

```bash
pip install shodan requests
```

## Usage

1. Export your Shodan API key once:

   ```bash
   export SHODAN_API_KEY=your-key-here
   ```

2. Run a script — either from the repository root or from anywhere:

   ```bash
   python3 Confluence/confluence.py
   ```

The only script with command-line options is `enigma2_messages/enigma2_message.py`, which sends an on-screen message to an Enigma2 box:

```bash
python3 enigma2_messages/enigma2_message.py -H 192.168.1.10 -P 80 -M "Hello World..." -T 30 -E 1
```

Options: `-H/--host` (IP address of the box), `-P/--port` (default 80), `-T/--timeout` (seconds the message stays on screen), `-M/--message` (text to display), `-E/--errortype` (1 = info, 2 = warning, 3 = error, 0 = yes/no).

Every Shodan query used by these scripts is listed in [queries.md](queries.md) so you can paste them straight into the Shodan search UI.

## Scripts

### Application and infrastructure

| Script | Purpose |
|---|---|
| `Confluence/confluence.py` | Searches Shodan for Confluence and tests the LFI/RCE via the `/rest/tinymce/1/macro/preview` endpoint; found hosts are saved to `cfg/Confluence.cfg`. |
| `Jira/jira.py` | Searches Shodan for Jira servers (`http.component:jira`) and tests the Jira SSRF. |
| `Jira/jira-lfi.py` | Searches Shodan for Jira servers (`http.component:jira`) and tests the CVE-2026-21606/21607 unauthenticated file read — a double-encoded `..%252f` traversal through the legacy jQuery provider under `/download`, which serves files from the Jira web application (WEB-INF included) without credentials. Found hosts are saved to `cfg/jira-lfi.cfg`. |
| `Jenkins/jenkins.py` | Searches Shodan for Jenkins servers (`x-jenkins 200`) and checks for vulnerable instances. |
| `SonarQube/sonar.py` | Searches Shodan for SonarQube instances by favicon hash and checks which ones require no login. |
| `Kibana/kib.py` | Searches Shodan for Kibana (`http.component:"kibana" port:"443"`). |
| `grafana/grafana.py` | Searches Shodan for Grafana (`title:"Grafana" port:"443"`) and tests default credentials; login URLs found are saved to `cfg/default.txt`. |
| `Nuxeo/nux.py` | Searches Shodan for Nuxeo and tests the Nuxeo RCE. |
| `oodo/oodo.py` | Searches Shodan for Odoo and tests the Odoo LFI (CVE-2019-14322). |
| `Symfony/symfony.py` | Searches Shodan for Symfony dev mode (`X-Debug-Token-Link`) to expose PHP info and AWS credentials. |
| `django/django.py` | Searches Shodan for Django servers showing `DisallowedHost` pages that leak AWS keys. |
| `op5/op5.py` | Searches Shodan for OP5 and tests the OP5 RCE. |
| `openfire/openfire.py` | Searches Shodan for the Openfire Admin Console and tests the Openfire SSRF. |
| `splunk/splunk.py` | Searches Shodan for Splunk servers on AWS with default configuration. |
| `splunk-info/splunk-info.py` | Searches Shodan for Splunk and tests the CVE-2018-11409 information disclosure. |
| `sap/sap-add-admin.py` | Searches Shodan for SAP NetWeaver hosts and tests the "add admin" exploit. |
| `weblogic/weblogic.py` | Searches Shodan for Oracle WebLogic on port 7001 and tests for potential RCE. |
| `tomcat/tomcat-webinf.py` | Searches Shodan for Apache Tomcat on Windows and checks for an exposed `WEB-INF/web.xml`. |
| `docker/docker.py` | Searches Shodan for exposed Docker APIs (`port:2375 product:"Docker"`) and attempts container hijack; results are written to `cfg/` and `cfg-hijacked/`. |
| `kubernetes/kubernetes.py` | Searches Shodan by company SSL certificate name and checks whether matched hosts expose the Kubernetes API. |
| `etcd/etcd.py` | Searches Shodan for exposed etcd (`port:"2379" product:"etcd"`) and logs the retrieved files; `grep aws *.cfg` finds leaked keys. |
| `Shipyard/shipyard.py` | Searches Shodan for Shipyard Docker management panels and tries the default credentials. |
| `traefik/traefik.py` | Searches Shodan for Traefik dashboards and checks for certificate leaks. |
| `simplehttp/simple.py` | Searches Shodan for Python SimpleHTTPServer instances. |
| `wamp-xdebug/wamp-xdebug.py` | Searches Shodan for WAMPSERVER homepages and tests the Xdebug RCE. |
| `gsoap/gsoap.py` | Searches Shodan for gSOAP/2.8 services and tests the gSOAP LFI. |
| `Jaspersoft/jasper.py` | Searches Shodan for TIBCO Jaspersoft and tests the LFI (CVE-2018-18809). |
| `GetSimpleCMS/cms.py` | Searches Shodan for GetSimple CMS instances and tests the RCE. |
| `astra/astra.py` | Searches Shodan for Astra IPTV control panels. |
| `stalker-m3u/stalker-m3u.py` | Searches Shodan for Stalker Portal IPTV servers and retrieves M3U playlists. |
| `nessus/nessus.py` | Searches Shodan for Nessus scanners and tries the `admin:admin` login. |
| `ollama/ollama.py` | Searches Shodan for exposed Ollama instances (`port:11434`) and sends a test prompt to the `/api/generate` API; results are written to `output.txt`. |
| `n8n/n8n.py` | Searches Shodan for exposed n8n workflow automation (`port:5678`) and checks whether the REST API answers without authentication — an open editor allows unauthenticated workflow execution. Findings saved to `cfg/`. |
| `jupyter/jupyter.py` | Searches Shodan for Jupyter Notebook servers (`product:"Jupyter Notebook"`) and checks whether the kernel API answers unauthenticated — open kernels allow arbitrary code execution. Findings saved to `cfg/`. |
| `ray/ray.py` | Searches Shodan for exposed Ray dashboards (`port:8265`, ShadowRay) and checks whether the version API answers unauthenticated — open dashboards allow cluster job submission. Findings saved to `cfg/`. |
| `minio/minio.py` | Searches Shodan for exposed MinIO object storage (`product:"MinIO"`) and checks the public health endpoint plus anonymous root listing. Findings saved to `cfg/`. |
| `registry/registry.py` | Searches Shodan for exposed Docker Registry v2 (`port:5000`, `Docker-Distribution-API-Version`) and pulls the image catalog, which leaks private images. Findings saved to `cfg/`. |
| `flowise/flowise.py` | Searches Shodan for exposed Flowise (`port:3000`) and Langflow (`port:7860`) LLM workflow builders — unauthenticated instances allow code execution through flow nodes. Findings saved to `cfg/`. |
| `nodered/nodered.py` | Searches Shodan for Node-RED editors served without authentication — an open editor allows arbitrary command execution via injected nodes. Findings saved to `cfg/`. |
| `portainer/portainer.py` | Searches Shodan for Portainer management panels reachable publicly (`http.title:"Portainer"`) and logs version info from the status API. Findings saved to `cfg/`. |
| `rabbitmq/rabbitmq.py` | Searches Shodan for RabbitMQ management interfaces (`port:15672`) and tries the default `guest:guest` account against the API. Findings saved to `cfg/`. |
| `gitlab/gitlab.py` | Searches Shodan for GitLab instances exposing `/api/v4/version` without a token, which usually means unauthenticated user enumeration too. Findings saved to `cfg/`. |
| `retool/retool.py` | Searches Shodan for self-hosted Retool instances — internal tool builders wired directly into company databases. Findings saved to `cfg/`. |
| `litellm/litellm.py` | Searches Shodan for LiteLLM proxies serving `/v1/models` without a key, exposing upstream LLM providers and potentially their API keys. Findings saved to `cfg/`. |
| `openwebui/openwebui.py` | Searches Shodan for Open WebUI instances (`http.title:"Open WebUI"`) answering their config API unauthenticated — open signup lets anyone burn the host's GPU. Findings saved to `cfg/`. |
| `llamacpp/llamacpp.py` | Searches Shodan for llama.cpp llama-server instances (`http.title:"llama.cpp"`) and pulls `/v1/models` plus `/props` unauthenticated — the loaded model, its file path and default generation settings. Findings saved to `cfg/`. |
| `vllm/vllm.py` | Searches Shodan for exposed vLLM OpenAI-compatible servers on port 8000 and pulls `/v1/models` without a key — model listing on servers actively targeted by LLMjacking crews. Findings saved to `cfg/`. |
| `koboldcpp/koboldcpp.py` | Searches Shodan for KoboldCpp / KoboldAI servers (`http.title:"KoboldAI"`, default port 5001) and pulls the model list without credentials. Findings saved to `cfg/`. |
| `localai/localai.py` | Searches Shodan for LocalAI instances (`"LocalAI" port:8080`) and pulls `/v1/models` unauthenticated — a self-hosted drop-in replacement for the OpenAI API. Findings saved to `cfg/`. |
| `lmstudio/lmstudio.py` | Searches Shodan for LM Studio servers (`port:1234 "/v1/models"`) and pulls the local model list without credentials. Findings saved to `cfg/`. |
| `textgenwebui/textgenwebui.py` | Searches Shodan for text-generation-webui (oobabooga) instances (`http.title:"Text generation web UI" port:7860`) serving the OpenAI-compatible API unauthenticated. Findings saved to `cfg/`. |
| `chromadb/chromadb.py` | Searches Shodan for exposed Chroma vector databases (port 8000) and pulls the collections list — the embedding stores behind RAG pipelines, readable without a key. Findings saved to `cfg/`. |
| `comfyui/comfyui.py` | Searches Shodan for ComfyUI image-generation workflow servers (`http.title:"ComfyUI"`, port 8188) and pulls `/system_stats` unauthenticated — version and GPU info from a queue anyone can submit jobs to. Findings saved to `cfg/`. |
| `dify/dify.py` | Searches Shodan for self-hosted Dify LLM app platforms and reads the unauthenticated `/console/api/setup` endpoint — instances that have not finished setup can be taken over by completing admin creation. Findings saved to `cfg/`. |
| `gpt4all/gpt4all.py` | Searches Shodan for GPT4All servers (port 4891) and pulls `/v1/models` without a key — the locally loaded models. Findings saved to `cfg/`. |
| `gradio/gradio.py` | Searches Shodan for Gradio apps by the standard Gradio favicon hash (`http.favicon.hash:945408572`) and pulls `/config` unauthenticated — component tree, function signatures and parameters of every app. Findings saved to `cfg/`. |
| `librechat/librechat.py` | Searches Shodan for LibreChat front-ends and reads `/api/config` unauthenticated — modelSpecs with their system prompts and the configured providers (issue #12688). Findings saved to `cfg/`. |
| `mlflow/mlflow.py` | Searches Shodan for MLflow tracking servers (port 5000) and pulls the experiments API unauthenticated — every experiment, run and downloadable artifact. Findings saved to `cfg/`. |
| `openclaw/openclaw.py` | Searches Shodan for OpenClaw / Clawdbot agent gateways (port 18789) and reads `/api/v1/status` unauthenticated — agent id, skills and auth mode; an open gateway is an open agent. Findings saved to `cfg/`. |
| `qdrant/qdrant.py` | Searches Shodan for Qdrant vector databases (port 6333) and pulls `/collections` unauthenticated — every vector collection behind the company's RAG pipelines. Findings saved to `cfg/`. |
| `sdwebui/sdwebui.py` | Searches Shodan for AUTOMATIC1111 stable-diffusion-webui instances (port 7860) and pulls `/sdapi/v1/sd-models` unauthenticated — model list and free image generation. Findings saved to `cfg/`. |
| `weaviate/weaviate.py` | Searches Shodan for Weaviate vector databases (port 8080) and pulls `/v1/schema` plus `/v1/meta` unauthenticated — every class definition and the version/modules in use. Findings saved to `cfg/`. |
| `invokeai/invokeai.py` | Searches Shodan for InvokeAI image-generation servers (`http.title:"InvokeAI"`) and reads `/api/v1/app_version` unauthenticated — version and model info from a generator anyone can drive. Findings saved to `cfg/`. |
| `mcp/mcp.py` | Searches Shodan for Model Context Protocol (MCP) server endpoints and tests the `/mcp` transport — a `text/event-stream` or 405/406 answer marks a reachable MCP endpoint. Findings saved to `cfg/`. |
| `milvus/milvus.py` | Searches Shodan for Milvus vector databases on the HTTP port 9091 and pulls the legacy REST collection list — the vector stores behind RAG pipelines. Findings saved to `cfg/`. |
| `oneapi/oneapi.py` | Searches Shodan for One API / New API LLM gateways (`http.title:"One API"`) and reads `/api/status` unauthenticated — version and relay config of the token pool fronting the operator's provider keys. Findings saved to `cfg/`. |
| `sillytavern/sillytavern.py` | Searches Shodan for SillyTavern LLM front-ends (`http.title:"SillyTavern"`) and reads `/version` unauthenticated — exposed instances share one whitelist-less server between all visitors. Findings saved to `cfg/`. |
| `streamlit/streamlit.py` | Searches Shodan for Streamlit apps (`http.title:"Streamlit"`, standard favicon hash) and checks `/_stcore/health` — open dashboards expose the app's data to any visitor. Findings saved to `cfg/`. |
| `tgi/tgi.py` | Searches Shodan for HuggingFace Text Generation Inference servers (`http.html:"text-generation-inference" port:8080`) and reads `/info` unauthenticated — model id, dtype and concurrency limits. Findings saved to `cfg/`. |
| `kafkaui/kafkaui.py` | Searches Shodan for exposed Kafka UI (Provectus) instances answering the clusters API unauthenticated — open access to every topic's data. Findings saved to `cfg/`. |
| `grafanads/grafana-ds.py` | Searches Shodan for Grafana instances with anonymous access enabled and pulls `/api/datasources` — internal database hosts, users and sometimes passwords. Findings saved to `cfg/`. |
| `argocd/argocd.py` | Searches Shodan for Argo CD instances with anonymous access and pulls the applications API — manifests embed Helm values, Git URLs and frequently credentials. Findings saved to `cfg/`. |
| `metabase/metabase.py` | Searches Shodan for Metabase instances exposing `/api/session/properties` — an unconfigured instance leaks its setup token, enough to create an admin account. Findings saved to `cfg/`. |
| `harbor/harbor.py` | Searches Shodan for Harbor registries exposing the users API unauthenticated — private production image registries. Findings saved to `cfg/`. |
| `nexus/nexus.py` | Searches Shodan for Nexus Repository instances with anonymous browsing (the default) — repository and artifact lists. Findings saved to `cfg/`. |
| `artifactory/artifactory.py` | Searches Shodan for JFrog Artifactory instances with anonymous API access — repository lists and the internal builds inside them. Findings saved to `cfg/`. |
| `artex/artex.py` | Searches Shodan for exposed ARTEX AI pentesting consoles and identifies which serve the backdoored `tomicdd/artex` build (fixed UI build ID `3aC1db3gGU08O4UHbAt4J` on every page). One passive `GET /` per host — the login endpoint that carries the backdoor is never touched. Findings saved to `cfg/`. |
| `cairn/cairn.py` | Searches Shodan for exposed Cairn servers (oritera's unauthenticated AI pentest-agent board: `reason-chip-running` UI marker + a `title:"Cairn"` census, since the bare title also matches cairn.info). Confirms each host with read-only `GET /openapi.json`, `/projects` and `/settings` — the board API accepts writes unauthenticated, so none are sent. Findings saved to `cfg/`. |
| `Hermes/hermes.py` | Searches Shodan for exposed Hermes Agent dashboards (`http.title:"Hermes Agent" port:9119`, plus the `Server: HermesWebUI` WebUI on 8878). Hermes is a general-purpose agent frequently run with approvals off by attack operators, so an exposed dashboard is an exposed agent. Findings saved to `cfg/`. |
| `CyberStrikeAI/cyberstrikeai.py` | Searches Shodan for exposed CyberStrikeAI operator consoles (page title, favicon hashes, the rename-surviving `brand-wordmark__core` wordmark and `c2.css`, its self-signed cert CN, and Basic auth realms), flags likely honeypots via Shodan honeyscore and skips the AS398823 decoy fleet. Findings saved to `cfg/`. |
| `PentAGI/pentagi.py` | Searches Shodan for exposed PentAGI consoles (page title, favicon, `PentAGI CA` certificate, Basic auth realms) and confirms each host with the unauthenticated `/api/v1/info` endpoint; skips the AS398823 decoy fleet. Findings saved to `cfg/`. |
| `AntiFox/antifox.py` | Searches Shodan for AntiFox consoles — the renamed ARTEX fork — by its Chinese page description (`AI 驱动的自主渗透测试平台`) and `antifox` Basic auth realms. Findings saved to `cfg/`. |
| `opencode/opencode.py` | Searches Shodan for exposed OpenCode agent servers on port 4096 and probes `/api/info` and `/doc` — an answer without credentials means the AI coding agent (and the shell commands it runs) is reachable. Findings saved to `cfg/`. |
| `AutoCVE/autocve.py` | Searches Shodan for exposed AutoCVE consoles (`http.title:"AutoCVE"`, `Welcome to AutoCVE API`) — agents that audit source code for new CVEs; the largest remaining exposed agentic framework (256 hosts). Findings saved to `cfg/`. |
| `AgentZero/agent-zero.py` | Searches Shodan for exposed Agent Zero web UIs (title excluding `Sales`/`Admin Console` false positives) — a general-purpose agent in a Kali container with a built-in hacker profile, so exposure is one prompt away from offensive work. Findings saved to `cfg/`. |
| `RedAmon/redamon.py` | Searches Shodan for exposed RedAmon pentest-platform consoles (favicons, title, `redamon-theme` script, page description, Basic auth realms). Findings saved to `cfg/`. |
| `HexStrike/hexstrike.py` | Searches Shodan for exposed HexStrike MCP servers (`product:"HexStrike"`) and probes `/health` — an answer means anyone can drive ~150 security tools over the unauthenticated API. Findings saved to `cfg/`. |
| `ARIA-X/aria-x.py` | Searches Shodan for exposed ARIA-X engagement consoles (title, `Server: ARIA-X/` banner, meta description) — an ARTEX/Cairn/PentAGI-derived engine on port 8787. Findings saved to `cfg/`. |
| `Strix/strix.py` | Searches Shodan for exposed Strix consoles (`Strix Results` title, `StrixViewer` header) — agent teams in a Kali sandbox, used in the real Gambit card-theft campaign. Findings saved to `cfg/`. |
| `CyberStrike/cyberstrike.py` | Searches Shodan for the other CyberStrike (`cs-theme-preload` theme marker, title on ports 4096–4098) — not to be confused with CyberStrikeAI. Findings saved to `cfg/`. |
| `Xalgorix/xalgorix.py` | Searches Shodan for exposed Xalgorix dashboards (favicons, title, `xalgorix.theme` script) — an agent that re-exploits findings with no approval steps. Findings saved to `cfg/`. |
| `VulneratorAI/vulnerator.py` | Searches Shodan for exposed Vulnerator AI consoles (`Vulnerator Console` title) — a Hermes-brain agent driving Kali and Playwright over MCP. Findings saved to `cfg/`. |
| `actuator/actuator.py` | Searches Shodan for Spring Boot applications and probes `/actuator/env` (dumps database passwords and API keys) and `/actuator/heapdump` (parseable for credentials from memory). Findings saved to `cfg/`. |

### Network devices and CVEs

| Script | Purpose |
|---|---|
| `cisco/cisco.py` | Searches Shodan for Cisco devices. |
| `cisco/asa-2020.py` | Searches Shodan for Cisco ASA webvpn hosts and tests CVE-2020-3452 (path traversal). |
| `zte/zte.py` | Searches Shodan for ZTE F460/F660 routers and tests CVE-2014-2321 RCE. |
| `boa/boa.py` | Searches Shodan for Boa HTTP servers on wireless IP cameras with the default `admin` / blank password. |
| `netwave/netwave.py` | Searches Shodan for Netwave IP cameras and tests the path traversal. |
| `uc_http/uchttp.py` | Searches Shodan for `uc-httpd 1.0.0` servers and tests the path traversal. |
| `dvr/dvr-login.py` | Searches Shodan for DVR login pages (`/login.rsp`) and tests CVE-2018-9995 (credential disclosure). |
| `NetSuveillance/netsuv.py` | Searches Shodan for NETSurveillance WEB interfaces. |
| `engima2_cline/engima2_cline.py` | Searches Shodan for Enigma2 OpenWebif boxes and grabs CCcam configuration files. |
| `engima2_movies/movies.py` | Searches Shodan for Enigma2 OpenWebif boxes and lists movies on the box. |
| `engima2_stream/streams.py` | Searches Shodan for Enigma2 OpenWebif boxes and grabs the current stream URL. |
| `engima2_watching/watching.py` | Searches Shodan for Enigma2 OpenWebif boxes and reports which channel they are watching. |
| `enigma2_messages/enigma2_message.py` | Sends a message to the screen of an Enigma2 box (see Usage above). |
| `fos-streamer/fos.py` | Searches Shodan for FOS-Streaming panels and tries the default logins. |
| `assets/assets.py` | Searches Shodan for a company's assets based on the SSL certificate name — edit `SEARCH_FOR` to your target company name. |

### IP cameras and webcams

| Script | Purpose |
|---|---|
| `IP Webcam/ipwebcam.py` | Searches Shodan for the Android "IP Webcam" app. |
| `IPCAM/ipcam.py` | Searches Shodan for ipCAM devices running thttpd. |
| `lilin/liln.py` | Searches Shodan for Merit LILIN IP cameras. |
| `maygion/maygion.py` | Searches Shodan for Maygion cameras with default authentication. |
| `mobotix/mobotix.py` | Searches Shodan for Mobotix CCTV cameras and tries the default credentials. |
| `SecuritySpy/securityspy.py` | Searches Shodan for SecuritySpy camera servers. |
| `androidcam/androidcam.py` | Searches Shodan for Android webcam servers with no authentication. |
| `cams/cams.py` | Searches Shodan for open webcams with screenshots (`has_screenshot:true port:554`). |
| `camshots/camshots.py` | Searches Shodan for the camera families indexed with screenshots (Hikvision, uc-httpd, D-Link/Airlink, Boa, thttpd) and probes their unauthenticated snapshot paths (`/onvif-http/snapshot`, `/image/jpeg.cgi`, `/snapshot.jpg`, …), confirming hits by JPEG magic bytes. Confirmed URLs saved to `cfg/camshots.cfg`; images are not downloaded. |
| `tenvis/tenvis.py` | Searches Shodan for TENVIS IP cameras with live streams. |

## Author

Robbie Wiggins — [What-Security](https://www.what-security.co.uk) · [GitHub](https://github.com/random-robbie)

## Disclaimer / Authorised use

These scripts are for authorised security testing and responsible disclosure only. Do not use them against systems you do not have permission to test. Use at your own risk — what you do with this code is your responsibility, not mine.
