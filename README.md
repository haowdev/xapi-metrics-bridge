# xapi-metrics-bridge
 XCP-ng (XenServer) Prometheus Exporter

Automatically exports _all_ statistics from the [RRD metrics database](https://xapi-project.github.io/xen-api/metrics.html) from Xen.

Derived from [MikeDombo/xen-exporter](https://github.com/MikeDombo/xen-exporter) (see `LICENSE`). Metric names (`xen_*`) and the `XEN_*` environment variables are unchanged, so existing dashboards and configurations keep working.

# Usage

```cmd
docker run -e XEN_USER=<user> -e XEN_PASSWORD=<password> -e XEN_HOST=<host> -e XEN_CA_FILE=/ca.pem -v ./host-cert.pem:/ca.pem:ro -p 9100:9100 --rm ghcr.io/<owner>/xapi-metrics-bridge:latest
```

Metrics are served on `/metrics` only. Use a dedicated read-only XAPI account (a read-only RBAC role is enough) rather than `root`.

| Variable | Default | Description |
|---|---|---|
| `XEN_USER` | _required_ | XAPI user name. |
| `XEN_PASSWORD` / `XEN_PASSWORD_FILE` | _one required_ | Password, or the path of a file containing it (Docker/Compose secrets). Setting both is an error. |
| `XEN_HOST` | `localhost` | Host to connect to. If it is a pool member, the exporter follows the redirect to the pool master. |
| `XEN_MODE` | `host` | `pool` collects metrics from every host in the pool. |
| `XEN_SSL_VERIFY` | `true` | Verify the host TLS certificate. Disabling it exposes the credentials to anyone on the network path. |
| `XEN_CA_FILE` | _unset_ | PEM file to trust instead of the system store. Point it at the host's self-signed certificate to verify it. |
| `XEN_SSL_CHECK_HOSTNAME` | `true` | Set to `false` to validate only the certificate chain, e.g. when connecting by an IP that is not in the certificate. |
| `XEN_RRD_AUTH` | `session` | `session` authenticates `rrd_updates` with the XAPI session, so the password is only sent at login. `basic` sends the credentials with HTTP Basic auth. `session` falls back to `basic` per host if the host rejects it. |
| `XEN_TIMEOUT` | `10` | Seconds to wait on an unresponsive host before reporting it down via `xen_host_up`. |
| `XEN_CACHE_TTL` | `5` | Seconds a scrape result is reused, so overlapping scrapes share one XAPI login. `0` disables it. |
| `HALT_ON_NO_UUID` | `false` | Report a host as down when a metric references an SR UUID that does not exist. |
| `BIND` / `PORT` | `127.0.0.1` / `9100` | Listen address. The container image sets `BIND=0.0.0.0`; restrict access with the published port or a firewall. |

Boolean variables accept `true`/`false`, `1`/`0`, `yes`/`no` and `on`/`off`; any other value is rejected at startup.

After repeated failed logins the exporter waits (15s, doubling up to 10 minutes) before trying again, so a wrong password does not lock out the account.

## Upgrading from earlier versions
- `XEN_USER` and a password are now required; there is no default of `root` and an empty password is rejected.
- The exporter listens on `127.0.0.1` by default. The container image still listens on all interfaces.
- Only `/metrics` is served; other paths return 404.
- The container runs as a non-root user.
- Metric and label values are escaped, and metric names are restricted to `[a-z0-9_]`.
- Invalid boolean values (e.g. a typo in `XEN_SSL_VERIFY`) are now an error instead of silently meaning `false`.

# Grafana
A Grafana dashboard is [available here](https://grafana.com/grafana/dashboards/16588) (id 16588), which graphs most of the critical metrics
gathered by this exporter.

![Grafana dashboard sample 1](https://grafana.com/api/dashboards/16588/images/12479/image)
![Grafana dashboard sample 2](https://grafana.com/api/dashboards/16588/images/12482/image)



# Example setup for a XenServer cluster

docker-compose.yml

```
version: '2.4'
services:
  xen01:
    container_name: xen01
    image: ghcr.io/<owner>/xapi-metrics-bridge:latest
    environment:
      - XEN_HOST=10.10.10.101
      - XEN_USER=monitoring
      - XEN_PASSWORD_FILE=/run/secrets/xen_password
      - XEN_CA_FILE=/certs/xen01.pem
      - XEN_SSL_CHECK_HOSTNAME=false
    volumes:
      - ./certs/xen01.pem:/certs/xen01.pem:ro
    secrets:
      - xen_password

  xen02:
    container_name: xen02
    image: ghcr.io/<owner>/xapi-metrics-bridge:latest
    environment:
      - XEN_HOST=10.10.10.102
      - XEN_USER=monitoring
      - XEN_PASSWORD_FILE=/run/secrets/xen_password
      - XEN_CA_FILE=/certs/xen02.pem
      - XEN_SSL_CHECK_HOSTNAME=false
    volumes:
      - ./certs/xen02.pem:/certs/xen02.pem:ro
    secrets:
      - xen_password

secrets:
  xen_password:
    file: ./xen_password.txt
```

The XCP-ng host certificate is self-signed. Extract only the certificate on each host with `openssl x509 -in /etc/xensource/xapi-ssl.pem -out xen01.pem` (the source file also contains the private key, which must never be copied) and pass it with `XEN_CA_FILE`; the connection is then verified against exactly that certificate. In `XEN_MODE=pool` every pool member has its own certificate, so put all of them in the one file (concatenate the PEMs). Avoid `XEN_SSL_VERIFY=false`.

# Development

```cmd
python -m pip install --require-hashes -r requirements.txt
python -m unittest discover -s tests
```

Dependencies are pinned with hashes. After editing `requirements.in`, regenerate the lock file with `pip-compile --generate-hashes --allow-unsafe --strip-extras -o requirements.txt requirements.in`.

prometheus.yml

```
  - job_name: xenserver
    scrape_interval: 60s
    scrape_timeout: 50s
    static_configs:
    - targets:
      - xen01:9100
      - xen02:9100
```

# Limitations

No Prometheus help (comments) or types are currently emitted since all the metrics are being formatted almost entirely automatically.
Meaning that there is no list in the code of what metrics will be emitted, nor is there a list of nice descriptions for each metric type.
When using a cluster, assumes that the username and password of the poolmaster and hosts are the same.

If you use XEN_MODE=pool, you must have the same credentials for all hosts in your pool

# TODO
- Proper Prometheus help and types for known metrics
- Additional metrics beyond what RRD provides? Perhaps like https://github.com/lovoo/xenstats_exporter
# List of all statistics
<details>

- xen_host_avgqu_sz
- xen_host_cpu
- xen_host_cpu_avg
- xen_host_cpu_avg_freq
- xen_host_cpu_c0
- xen_host_cpu_c1
- xen_host_cpu_p0
- xen_host_cpu_p1
- xen_host_cpu_p2
- xen_host_inflight
- xen_host_io_throughput_read
- xen_host_io_throughput_total
- xen_host_io_throughput_write
- xen_host_iops_read
- xen_host_iops_total
- xen_host_iops_write
- xen_host_iowait
- xen_host_latency
- xen_host_loadavg
- xen_host_memory_free_kib
- xen_host_memory_reclaimed
- xen_host_memory_reclaimed_max
- xen_host_memory_total_kib
- xen_host_pif_rx
- xen_host_pif_tx
- xen_host_pool_session_count
- xen_host_pool_task_count
- xen_host_read
- xen_host_read_latency
- xen_host_sr_cache_hits
- xen_host_sr_cache_misses
- xen_host_sr_cache_size
- xen_host_tapdisks_in_low_memory_mode
- xen_host_up
- xen_host_write
- xen_host_write_latency
- xen_host_xapi_allocation_kib
- xen_host_xapi_free_memory_kib
- xen_host_xapi_live_memory_kib
- xen_host_xapi_memory_usage_kib
- xen_host_xapi_open_fds
- xen_vm_cpu
- xen_vm_memory
- xen_vm_memory_internal_free
- xen_vm_memory_target
- xen_vm_vbd_avgqu_sz
- xen_vm_vbd_inflight
- xen_vm_vbd_io_throughput_read
- xen_vm_vbd_io_throughput_total
- xen_vm_vbd_io_throughput_write
- xen_vm_vbd_iops_read
- xen_vm_vbd_iops_total
- xen_vm_vbd_iops_write
- xen_vm_vbd_iowait
- xen_vm_vbd_latency
- xen_vm_vbd_read
- xen_vm_vbd_read_latency
- xen_vm_vbd_write
- xen_vm_vbd_write_latency
- xen_vm_vif_rx
- xen_vm_vif_tx
- xen_collector_duration_seconds
</details>
