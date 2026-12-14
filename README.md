# DynNetFlow Vision

Version 0.4.0

A self-hosted dashboard for NetFlow/IPFIX traffic and discovered network topology.

## What it does

- Summarizes flows by exporter, direction, protocol, service, and conversation.
- Lets you select the observation point when multiple exporters send flows.
- Displays an interactive topology map using observed traffic and optional device discovery.
- Correlates VPN/IPsec inventory with observed IPsec flows; observed traffic alone does not prove a tunnel is established.
- Optionally reads device inventory through SNMP and supported read-only management APIs.
- Optionally receives tagged firewall events over syslog.

## Run with Docker Compose

Use Docker Compose v2. Copy `.env.example` to `.env` and set a unique `DASHBOARD_PASSWORD`. The supplied image reference points to the [Docker Hub release](https://hub.docker.com/r/gentipjetri/dynnetflow-vision).

For a local source build, build the image with `docker build -t dynnetflow-vision:0.4.0 .` and set `IMAGE=dynnetflow-vision:0.4.0` in `.env`.

For a live network, set `DEMO_MODE=false` and configure:

- `COLLECTOR_BIND_IP`: the Docker host interface reachable by flow exporters.
- `LOCAL_NETWORKS`: your internal network prefixes.
- `EXPORTER_ALLOWLIST`: permitted exporter source addresses; set this rather than accepting traffic from any source.
- `EDGE_EXPORTER`: optional source address for the one designated edge exporter.
- `HOST_BIND_IP`: keep loopback for local-only dashboard access, or use a protected management interface.

Configure routers to send NetFlow/IPFIX to the Docker host on UDP port `2055`. The dashboard defaults to TCP port `8098`; optional syslog uses UDP port `5514`. Change published ports or host bindings in `.env` as needed. Exporter source addresses are those seen by the collector and may differ if NAT or Docker Desktop rewrites them.

After setting `.env`, run `docker compose pull` when using a published image, then `docker compose up -d`. Check status with `docker compose ps`; view logs with `docker compose logs`.

Set `DEMO_MODE=true` to view sample data without connecting to network devices. Optional discovery settings are in `config/discovery.example.json`, `config/rest-devices.example.json`, and `config/zones.example.json`. Copy and customize only the files you need. Use read-only credentials and restrict discovery to authorized devices.

## Security and data

- The dashboard currently uses HTTP, not HTTPS. Use a trusted reverse proxy for HTTPS and do not expose the dashboard or collector directly to the public internet.
- Keep `.env` and customized configuration files private. Share only `.env.example` and the `*.example.json` templates.
- Flow and event data are stored in the persistent `vision-data` Docker volume. `docker compose down -v` removes that data.
- Discovery polls configured or authorized devices using read-only requests; it does not sweep subnets.
