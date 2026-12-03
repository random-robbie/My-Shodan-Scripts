# Shodan Queries

Every Shodan query used by the scripts in this collection, in one place — paste
them straight into the [Shodan search UI](https://www.shodan.io/search) if you
would rather look at results than run a script. The scripts do the same search
and then probe each result with the request documented in the table in the
[README](README.md#scripts).

Set your API key once and run any script from the repository root:

```bash
export SHODAN_API_KEY=your-key-here
python3 docker/docker.py
```

## Application and infrastructure

| Script | Shodan query |
|---|---|
| `AgentZero/agent-zero.py` | `http.title:"Agent Zero"` (excluding `Sales` and `Admin Console` titles) |
| `AntiFox/antifox.py` | `http.html:"AI 驱动的自主渗透测试平台"` (AntiFox description) and `"realm="antifox` |
| `ARIA-X/aria-x.py` | `http.title:"ARIA-X · Engagement Console"`, `"Server: ARIA-X/` and `http.html:"autonomous security engagement control plane"` |
| `artex/artex.py` | `http.html:"3aC1db3gGU08O4UHbAt4J"` (backdoored build) and `port:8787 http.html:"ARTEX"` (all ARTEX consoles) |
| `AutoCVE/autocve.py` | `http.title:"AutoCVE"` and `http.html:"Welcome to AutoCVE API"` |
| `cairn/cairn.py` | `http.html:"reason-chip-running"` (current UI build) and `http.title:"Cairn" http.html:"cytoscape"` (all Cairn servers — bare `title:"Cairn"` also matches cairn.info) |
| `chromadb/chromadb.py` | `port:8000 "chroma"` |
| `comfyui/comfyui.py` | `http.title:"ComfyUI"` and `"comfyui" port:8188` |
| `CyberStrikeAI/cyberstrikeai.py` | `http.title:"CyberStrikeAI"`, `http.favicon.hash:-1349384020,-1149488178,-1389405690`, `http.html:"brand-wordmark__core"` (renamed builds), `ssl.cert.subject.cn:"CyberStrikeAI"` and `"realm="cyberstrikeai` |
| `Confluence/confluence.py` | `confluence` |
| `CyberStrike/cyberstrike.py` | `http.html:"cs-theme-preload"` and `http.title:"CyberStrike" -http.title:"CyberStrikeAI" port:4096,4097,4098` |
| `dify/dify.py` | `http.title:"Dify"` |
| `docker/docker.py` | `port:2375 product:"Docker"` |
| `etcd/etcd.py` | `port:"2379" product:"etcd"` |
| `flowise/flowise.py` | `port:3000 http.html:"Flowise"` and `port:7860 http.title:"Langflow"` |
| `gitlab/gitlab.py` | `http.title:"GitLab"` |
| `gradio/gradio.py` | `http.title:"Gradio"` (favicon hash 945408572 collides with FortiWeb — 132k false positives) |
| `grafana/grafana.py` | `title:"Grafana" port:"443"` |
| `GetSimpleCMS/cms.py` | `html:"GetSimple" country:"US" port:443` |
| `gpt4all/gpt4all.py` | `http.html:"gpt4all"` |
| `Jaspersoft/jasper.py` | `http.title:"Jaspersoft"` (the old `title:"TIBCO Jaspersoft:" port:"443" 1970"` was malformed and returned 0) |
| `Jenkins/jenkins.py` | `x-jenkins 200` |
| `Jira/jira.py` | `http.component:jira` |
| `Jira/jira-lfi.py` | `http.component:jira` |
| `jupyter/jupyter.py` | `product:"Jupyter Notebook"` |
| `Kibana/kib.py` | `http.component:"kibana" port:"443" -country:cn,fr,se,es,sg` |
| `kubernetes/kubernetes.py` | `ssl:"company x"` — replace with the target company name |
| `kafkaui/kafkaui.py` | `http.title:"Kafka UI"` |
| `koboldcpp/koboldcpp.py` | `http.title:"KoboldAI"` (KoboldCpp / KoboldAI Lite UI) |
| `librechat/librechat.py` | `http.title:"LibreChat"` |
| `litellm/litellm.py` | `http.title:"LiteLLM"` |
| `llamacpp/llamacpp.py` | `http.title:"llama.cpp"` and `port:8080 "llama" "completion"` (llama-server on its default port) |
| `localai/localai.py` | `"LocalAI" port:8080` |
| `mcp/mcp.py` | `http.html:"Model Context Protocol"`, `http.html:"mcp-server"` and `http.html:"mcp" "tools"` (probe `/mcp` + `/sse`) |
| `minio/minio.py` | `product:"MinIO"` |
| `mlflow/mlflow.py` | `http.title:"MLflow" port:5000` (probe `/version`; in the wild MLflow 2.x/3.x hosts 404 every `/api/2.0/...` route) |
| `milvus/milvus.py` | `http.html:"attu"` (Attu, the Milvus admin UI; `port:9091 "milvus"` matches Attu installs and proxies, not the Milvus REST API) |
| `n8n/n8n.py` | `port:5678 http.html:"n8n"` |
| `nodered/nodered.py` | `http.title:"Node-RED"` |
| `Nuxeo/nux.py` | `/nuxeo/ country:"US" port:"443"` |
| `ollama/ollama.py` | `port:11434 http.html:"Ollama is running" country:"US"` |
| `oodo/oodo.py` | `title:"odoo"` |
| `oneapi/oneapi.py` | `http.title:"One API"` |
| `openclaw/openclaw.py` | `http.title:"OpenClaw"`, `port:18789 "clawdbot"` and `port:18789 "auth_mode" "none"` |
| `opencode/opencode.py` | `port:4096 http.html:"opencode"` and `port:4096 http.title:"OpenCode"` |
| `openwebui/openwebui.py` | `http.title:"Open WebUI"` |
| `op5/op5.py` | `title:"op5"` |
| `openfire/openfire.py` | `title:"Openfire Admin Console"` |
| `PentAGI/pentagi.py` | `http.title:"PentAGI"`, `http.favicon.hash:-1596753120`, `ssl.cert.issuer.cn:"PentAGI CA"` and `"realm="pentagi` |
| `portainer/portainer.py` | `http.title:"Portainer"` |
| `qdrant/qdrant.py` | `port:6333 http.html:"qdrant"` |
| `rabbitmq/rabbitmq.py` | `port:"15672" "RabbitMQ"` |
| `RedAmon/redamon.py` | `http.favicon.hash:964522141,-1953467025`, `http.title:"RedAmon"`, `http.html:"redamon-theme"` and `"realm="redamon` |
| `ray/ray.py` | `port:8265` (probe `/api/version` filters for Ray) |
| `retool/retool.py` | `http.html:"Retool"` |
| `registry/registry.py` | `port:5000 "Docker-Distribution-API-Version"` |
| `sdwebui/sdwebui.py` | `http.html:"txt2img"` (A1111 UI tab marker) |
| `Shipyard/shipyard.py` | `title:"shipyard"` |
| `sillytavern/sillytavern.py` | `http.title:"SillyTavern"` |
| `simplehttp/simple.py` | `product:"SimpleHTTPServer"` |
| `SonarQube/sonar.py` | `http.favicon.hash:1485257654` |
| `Strix/strix.py` | `http.title:"Strix Results"` and `"StrixViewer` |
| `splunk/splunk.py` | `title:"splunkd" org:"Amazon.com"` |
| `splunk-info/splunk-info.py` | `splunkd port:"8000"` |
| `streamlit/streamlit.py` | `http.title:"Streamlit"` and `http.favicon.hash:-335242539` |
| `Symfony/symfony.py` | `"X-Debug-Token-Link" port:443` |
| `tomcat/tomcat-webinf.py` | `country:"US" org:"Amazon.com" product:"Apache Tomcat/Coyote JSP engine" os:"Windows 7 or 8"` |
| `traefik/traefik.py` | `title:"Traefik"` |
| `VulneratorAI/vulnerator.py` | `http.title:"Vulnerator Console"` |
| `weaviate/weaviate.py` | `port:8080 "weaviate"` |
| `weblogic/weblogic.py` | `product:"Oracle Weblogic" port:"7001" country:"US"` |
| `Xalgorix/xalgorix.py` | `http.favicon.hash:248472114,770611025,-1852521790,-559517389`, `http.title:"Xalgorix"` and `http.html:"xalgorix.theme"` |
| `wamp-xdebug/wamp-xdebug.py` | `title:"WAMPSERVER Homepage" country:"US"` |

## Network devices and CVEs

| Script | Shodan query |
|---|---|
| `assets/assets.py` | `SSL:"COMPANY NAME FROM SSL CERT" -"AkamaiGHost" -"GHost"` — replace with the target company name |
| `astra/astra.py` | `html:"Astra Control Panel"` |
| `actuator/actuator.py` | `http.html:"Whitelabel Error Page"` |
| `argocd/argocd.py` | `http.title:"Argo CD"` |
| `artifactory/artifactory.py` | `http.title:"Artifactory"` |
| `cisco/cisco.py`, `cisco/asa-2020.py` | `webvpn port:"443"` |
| `django/django.py` | `title:"DisallowedHost"` |
| `dvr/dvr-login.py` | `html:"/login.rsp"` |
| `gsoap/gsoap.py` | `gSOAP/2.8 country:us` |
| `grafanads/grafana-ds.py` | `title:"Grafana"` |
| `Hermes/hermes.py` | `http.title:"Hermes Agent" port:9119` (`http.server:"HermesWebUI"` returns 0 — dropped) |
| `harbor/harbor.py` | `http.title:"Harbor"` |
| `HexStrike/hexstrike.py` | `product:"HexStrike"` |
| `metabase/metabase.py` | `http.title:"Metabase"` |
| `NetSuveillance/netsuv.py` | `title:"NETSurveillance WEB"` |
| `nessus/nessus.py` | `title:"Nessus"` |
| `nexus/nexus.py` | `http.title:"Nexus Repository Manager"` |
| `sap/sap-add-admin.py` | `netweaver` |
| `stalker-m3u/stalker-m3u.py` | `title:"stalker_portal"` |

## IP cameras and webcams

| Script | Shodan query |
|---|---|
| `androidcam/androidcam.py` | `title:"Android Webcam Server"` |
| `boa/boa.py` | `Wireless Day/Night IP Camera` |
| `cams/cams.py` | `has_screenshot:true port:554` |
| `camshots/camshots.py` | `product:"Hikvision IP Camera" has_screenshot:true`, `product:"uc-httpd" has_screenshot:true`, `product:"D-Link/Airlink IP webcam http config" has_screenshot:true`, `product:"Boa Web Server" has_screenshot:true` and `product:"thttpd" has_screenshot:true` |
| `engima2_*/` (cline, movies, stream, watching) | `title:'Open Webif'` |
| `fos-streamer/fos.py` | `title:"FOS-Streaming panel by Tyfix"` |
| `IP Webcam/ipwebcam.py` | `title:"IP Webcam"` |
| `IPCAM/ipcam.py` | `Server: thttpd Basic realm="index.html"` |
| `lilin/liln.py` | `WWW-Authenticate: Basic realm="Merit LILIN Ent. Co., Ltd."` |
| `maygion/maygion.py` | `IPCamera_Logo` |
| `mobotix/mobotix.py` | `http.html:"mobotix"` (`http.component:"mobotix"` returns 0) |
| `netwave/netwave.py` | `Server: Netwave IP Camera` |
| `SecuritySpy/securityspy.py` | `title:SecuritySpy` |
| `tenvis/tenvis.py` | `GoAhead-Webs/2.5.0  realm="IPCamera"` |
| `uc_http/uchttp.py` | `Server: uc-httpd 1.0.0` |
| `zte/zte.py` | `title:"F460" "Mini web server 1.0 ZTE corp 2005" port:"80"` |

## Notes

- Some queries include `country:` or `org:` filters that were relevant when the
  script was written — widen them as needed.
- `assets/assets.py` and `kubernetes/kubernetes.py` need the company name
  edited into the query before running.
- `enigma2_messages/enigma2_message.py` takes its arguments on the command
  line instead of using a stored query — see the script for options.
