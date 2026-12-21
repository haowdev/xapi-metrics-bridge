import base64
import http.server
import ipaddress
import os
import re
import ssl
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import xmlrpc.client
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Mapping, Optional

import pyjson5
import XenAPI


class ConfigError(Exception):
    pass


def env_bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    value = raw.strip().lower()
    if value in ("true", "1", "yes", "on"):
        return True
    if value in ("false", "0", "no", "off"):
        return False
    raise ConfigError(f"{name} must be true or false, got {raw!r}")


_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")


def valid_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return len(host) <= 253 and bool(_HOSTNAME_RE.fullmatch(host))


def url_host(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


@dataclass(frozen=True)
class Config:
    user: str
    password: str = ""
    host: str = "localhost"
    mode: str = "host"
    verify_ssl: bool = True
    check_hostname: bool = True
    ca_file: str = ""
    halt_on_no_uuid: bool = False
    timeout: float = 10.0
    cache_ttl: float = 5.0
    rrd_auth: str = "session"
    bind: str = "127.0.0.1"
    port: int = 9100

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> "Config":
        user = env.get("XEN_USER", "").strip()
        if not user:
            raise ConfigError(
                "XEN_USER is required; use a dedicated read-only XAPI account instead of root"
            )

        password = env.get("XEN_PASSWORD", "")
        password_file = env.get("XEN_PASSWORD_FILE", "")
        if password and password_file:
            raise ConfigError("Set only one of XEN_PASSWORD and XEN_PASSWORD_FILE")
        if password_file:
            try:
                with open(password_file, encoding="utf-8") as f:
                    password = f.read().rstrip("\r\n")
            except OSError as e:
                raise ConfigError(f"Cannot read XEN_PASSWORD_FILE: {e}")
        if not password:
            raise ConfigError("XEN_PASSWORD or XEN_PASSWORD_FILE is required")

        host = env.get("XEN_HOST", "localhost").strip()
        if not valid_host(host):
            raise ConfigError(f"XEN_HOST is not a valid host name or address: {host!r}")

        mode = env.get("XEN_MODE", "host").strip() or "host"
        if mode not in ("host", "pool"):
            raise ConfigError("XEN_MODE must be host or pool")

        rrd_auth = env.get("XEN_RRD_AUTH", "session").strip() or "session"
        if rrd_auth not in ("session", "basic"):
            raise ConfigError("XEN_RRD_AUTH must be session or basic")

        try:
            timeout = float(env.get("XEN_TIMEOUT", "10"))
            cache_ttl = float(env.get("XEN_CACHE_TTL", "5"))
            port = int(env.get("PORT", "9100"))
        except ValueError as e:
            raise ConfigError(f"Invalid numeric setting: {e}")
        if timeout <= 0:
            raise ConfigError("XEN_TIMEOUT must be greater than 0")
        if cache_ttl < 0:
            raise ConfigError("XEN_CACHE_TTL must not be negative")
        if not 0 < port < 65536:
            raise ConfigError("PORT must be between 1 and 65535")

        ca_file = env.get("XEN_CA_FILE", "").strip()
        if ca_file and not os.path.isfile(ca_file):
            raise ConfigError(f"XEN_CA_FILE does not exist: {ca_file}")

        return cls(
            user=user,
            password=password,
            host=host,
            mode=mode,
            verify_ssl=env_bool(env, "XEN_SSL_VERIFY", True),
            check_hostname=env_bool(env, "XEN_SSL_CHECK_HOSTNAME", True),
            ca_file=ca_file,
            halt_on_no_uuid=env_bool(env, "HALT_ON_NO_UUID", False),
            timeout=timeout,
            cache_ttl=cache_ttl,
            rrd_auth=rrd_auth,
            bind=env.get("BIND", "127.0.0.1").strip() or "127.0.0.1",
            port=port,
        )


def build_ssl_context(cfg: Config) -> ssl.SSLContext:
    if not cfg.verify_ssl:
        return ssl._create_unverified_context()
    # With a CA file only that file is trusted, which allows pinning a self-signed host certificate.
    ctx = ssl.create_default_context(cafile=cfg.ca_file or None)
    if not cfg.check_hostname:
        ctx.check_hostname = False
    return ctx


class TimeoutSafeTransport(xmlrpc.client.SafeTransport):
    """XML-RPC over TLS with an explicit context and per-connection timeout."""

    def __init__(self, context: ssl.SSLContext, timeout: float):
        super().__init__(context=context)
        self._timeout = timeout

    def make_connection(self, host):
        conn = super().make_connection(host)
        conn.timeout = self._timeout
        return conn


class NoRedirect(urllib.request.HTTPRedirectHandler):
    # urllib would forward the Authorization header to the redirect target.
    def redirect_request(self, *args, **kwargs):
        return None


_SESSION_ID_RE = re.compile(r"session_id=[^&\s'\"]+")


def scrub(value) -> str:
    return _SESSION_ID_RE.sub("session_id=***", str(value))


def log(message) -> None:
    print(scrub(message), flush=True)


def esc_label(value) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def ident(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]", "_", value)


def labels_text(labels: Mapping[str, str]) -> str:
    return ", ".join(f'{ident(k)}="{esc_label(v)}"' for k, v in labels.items())


# Known SR metrics whose legends include the beginning of the UUID, rather than the full UUID
SR_METRICS = frozenset(
    [
        "io_throughput_total",
        "avgqu_sz",
        "inflight",
        "iops_write",
        "iops_total",
        "io_throughput_read",
        "read",
        "latency",
        "write_latency",
        "write",
        "io_throughput_write",
        "iowait",
        "read_latency",
        "iops_read",
    ]
)
SR_SHORT_LEN = 8


@dataclass(frozen=True)
class Legend:
    collector_type: str
    collector: str
    metric: str
    static_labels: tuple
    sr_uuid: Optional[str]
    sr_short: Optional[str]


_legend_cache: dict = {}
_LEGEND_CACHE_MAX = 100_000


def parse_legend(legend: str) -> Legend:
    """Legends are stable between scrapes, so the parsed form is cached."""
    parsed = _legend_cache.get(legend)
    if parsed is None:
        if len(_legend_cache) >= _LEGEND_CACHE_MAX:
            _legend_cache.clear()
        parsed = _legend_cache[legend] = _parse_legend(legend)
    return parsed


def _parse_legend(legend: str) -> Legend:
    parts = legend.split(":")[1:]
    collector_type = parts[0]
    collector = parts[1]
    metric_type = parts[2]
    static = {}
    sr_uuid = None
    sr_short = None

    if collector_type == "host" and "sr_" in metric_type:
        x = metric_type.split("sr_")[1]
        sr_uuid = x.split("_")[0]
        metric_type = "sr_" + "_".join(x.split("_")[1:])

    # Handle SR metrics which don't have a full UUID (and don't have sr_)
    if (
        collector_type == "host"
        and len(metric_type.split("_")[-1]) == SR_SHORT_LEN
        and "_".join(metric_type.split("_")[0:-1]) in SR_METRICS
    ):
        sr_short = metric_type.split("_")[-1]
        metric_type = "_".join(metric_type.split("_")[0:-1])

    if collector_type == "vm" and "vbd_" in metric_type:
        x = metric_type.split("vbd_")[1]
        static["vbd"] = x.split("_")[0]
        metric_type = "vbd_" + "_".join(x.split("_")[1:])

    if collector_type == "vm" and "vif_" in metric_type:
        x = metric_type.split("vif_")[1]
        static["vif"] = x.split("_")[0]
        metric_type = "vif_" + "_".join(x.split("_")[1:])

    if collector_type == "host" and "pif_" in metric_type:
        x = metric_type.split("pif_")[1]
        static["pif"] = x.split("_")[0]
        metric_type = "pif_" + "_".join(x.split("_")[1:])

    if "cpu" in metric_type:
        x = metric_type.split("cpu")[1]
        if x.isnumeric():
            static["cpu"] = x
            metric_type = "cpu"
        elif "-" in x:
            static["cpu"] = x.split("-")[0]
            metric_type = "cpu_" + x.split("-")[1]
    if "CPU" in metric_type:
        x = metric_type.split("CPU")[1]
        static["cpu"] = x.split("-")[0]
        metric_type = "cpu_" + "_".join(x.split("-")[1:])

    # Normalize metric names to lowercase and underscores
    metric = ident(metric_type.lower())
    return Legend(
        collector_type=collector_type,
        collector=collector,
        metric=metric,
        static_labels=tuple(static.items()),
        sr_uuid=sr_uuid,
        sr_short=sr_short,
    )


class Names:
    """UUID to name lookups, filled from bulk XAPI calls instead of one call per object."""

    VM_TTL = 300.0
    UNKNOWN_VM_REFRESH_MIN = 30.0

    def __init__(self):
        self.hosts: dict = {}
        self.srs: dict = {}
        self.sr_by_prefix: dict = {}
        self.vms: dict = {}
        self._vm_refreshed = float("-inf")

    def update_hosts(self, records: Mapping[str, dict]) -> None:
        self.hosts = {r["uuid"]: r["name_label"] for r in records.values()}

    def update_srs(self, records: Mapping[str, dict]) -> None:
        self.srs = {r["uuid"]: r["name_label"] for r in records.values()}
        by_prefix: dict = {}
        for sr_uuid in self.srs:
            by_prefix.setdefault(sr_uuid[:SR_SHORT_LEN], []).append(sr_uuid)
        self.sr_by_prefix = by_prefix

    def resolve_sr(self, short_uuid: str) -> Optional[str]:
        matches = self.sr_by_prefix.get(short_uuid, [])
        if len(matches) > 1:
            raise Exception(f"Found multiple SRs starting with UUID {short_uuid}")
        return matches[0] if matches else None

    def vm_name(self, session, vm_uuid: str) -> str:
        now = time.monotonic()
        since_refresh = now - self._vm_refreshed
        if since_refresh >= self.VM_TTL or (
            vm_uuid not in self.vms and since_refresh >= self.UNKNOWN_VM_REFRESH_MIN
        ):
            self._refresh_vms(session, now)
        return self.vms.get(vm_uuid, vm_uuid)

    def _refresh_vms(self, session, now: float) -> None:
        # Marked as attempted first so a failing call is not repeated for every metric.
        self._vm_refreshed = now
        try:
            records = session.xenapi.VM.get_all_records()
        except (XenAPI.Failure, OSError, xmlrpc.client.Error) as e:
            log(f"Failed to refresh VM names: {e}")
            return
        self.vms = {r["uuid"]: r["name_label"] for r in records.values()}


def collect_sr_usage(sr_records: Mapping[str, dict]) -> str:
    output = ""
    for sr_record in sr_records.values():
        labels = labels_text(
            {
                "sr_uuid": sr_record["uuid"],
                "sr": sr_record["name_label"],
                "type": sr_record["type"],
                "content_type": sr_record["content_type"],
            }
        )
        for metric, key in (
            ("xen_sr_physical_size", "physical_size"),
            ("xen_sr_physical_utilization", "physical_utilisation"),
            ("xen_sr_virtual_allocation", "virtual_allocation"),
        ):
            if key in sr_record:
                output += f"{metric}{{{labels}}} {sr_record[key]}\n"
    return output


class Collector:
    AUTH_BACKOFF_BASE = 15.0
    AUTH_BACKOFF_MAX = 600.0

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.ssl_ctx = build_ssl_context(cfg)
        self.names = Names()
        self._opener = urllib.request.build_opener(
            NoRedirect, urllib.request.HTTPSHandler(context=self.ssl_ctx)
        )
        self._lock = threading.Lock()
        self._cached: Optional[str] = None
        self._cached_at = 0.0
        self._master: Optional[str] = None
        self._auth_failures = 0
        self._retry_at = 0.0
        self._basic_hosts: set = set()

    def scrape(self) -> str:
        # One collection at a time; concurrent scrapes share the cached result.
        with self._lock:
            now = time.monotonic()
            if self._cached is not None and now - self._cached_at < self.cfg.cache_ttl:
                return self._cached
            output = self._collect()
            self._cached = output
            self._cached_at = time.monotonic()
            return output

    def _down(self, started: float) -> str:
        host_ip = esc_label(self.cfg.host)
        return (
            f'xen_host_up{{host_ip="{host_ip}"}} 0\n'
            f"xen_collector_duration_seconds {time.perf_counter() - started}\n"
        )

    def _new_session(self, host: str) -> XenAPI.Session:
        transport = TimeoutSafeTransport(self.ssl_ctx, self.cfg.timeout)
        return XenAPI.Session(f"https://{url_host(host)}", transport=transport)

    def _login_to(self, host: str) -> XenAPI.Session:
        cfg = self.cfg
        session = self._new_session(host)
        try:
            session.xenapi.login_with_password(cfg.user, cfg.password, "1.0", "xapi-metrics-bridge")
            return session
        except XenAPI.Failure as e:
            if not (e.details and e.details[0] == "HOST_IS_SLAVE" and len(e.details) > 1):
                raise
            master = str(e.details[1]).strip()
            if master == host or not valid_host(master):
                raise
        session = self._new_session(master)
        session.xenapi.login_with_password(cfg.user, cfg.password, "1.0", "xapi-metrics-bridge")
        self._master = master
        return session

    def _login(self) -> XenAPI.Session:
        candidates = [self._master] if self._master else []
        if self.cfg.host not in candidates:
            candidates.append(self.cfg.host)
        last_error: Optional[Exception] = None
        for host in candidates:
            try:
                return self._login_to(host)
            except XenAPI.Failure as e:
                if e.details and e.details[0] == "SESSION_AUTHENTICATION_FAILED":
                    raise
                last_error = e
            except Exception as e:
                last_error = e
            if host == self._master:
                self._master = None
        raise last_error

    def _logout(self, session: XenAPI.Session) -> None:
        try:
            session.xenapi.session.logout()
        except Exception as e:
            log(f"Failed to log out of XAPI session: {e}")

    def _collect(self) -> str:
        started = time.perf_counter()
        if time.monotonic() < self._retry_at:
            return self._down(started)

        try:
            session = self._login()
        except Exception as e:
            if isinstance(e, XenAPI.Failure) and e.details[:1] == ["SESSION_AUTHENTICATION_FAILED"]:
                self._auth_failures += 1
                delay = min(
                    self.AUTH_BACKOFF_MAX,
                    self.AUTH_BACKOFF_BASE * 2 ** (self._auth_failures - 1),
                )
                self._retry_at = time.monotonic() + delay
                log(f"XAPI authentication failed; not retrying for {delay:.0f}s")
            else:
                log(f"Failed to reach the pool master via {self.cfg.host}: {e}")
            return self._down(started)

        self._auth_failures = 0
        try:
            return self._collect_with_session(session, started)
        finally:
            self._logout(session)

    def _collect_with_session(self, session: XenAPI.Session, started: float) -> str:
        cfg = self.cfg
        host_records = session.xenapi.host.get_all_records()
        self.names.update_hosts(host_records)
        sr_records = session.xenapi.SR.get_all_records()
        self.names.update_srs(sr_records)

        if cfg.mode == "pool":
            targets = []
            for record in host_records.values():
                address = record.get("address", "")
                if valid_host(address):
                    targets.append(address)
                else:
                    log(f"Ignoring host {record.get('uuid')} with invalid address {address!r}")
        else:
            targets = [cfg.host]

        session_ref = session.handle

        def fetch(host):
            try:
                return host, self._fetch_rrd(host, session_ref), None
            except Exception as e:
                return host, None, e

        if len(targets) > 1:
            with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
                results = list(pool.map(fetch, targets))
        else:
            results = [fetch(h) for h in targets]

        output = ""
        for host, metrics, error in results:
            try:
                if error is not None:
                    raise error
                output += self._host_metrics(session, host, metrics)
                output += f'xen_host_up{{host_ip="{esc_label(host)}"}} 1\n'
            except Exception as e:
                log(f"Failed to collect metrics from host {host}: {e}")
                output += f'xen_host_up{{host_ip="{esc_label(host)}"}} 0\n'

        output += collect_sr_usage(sr_records)
        output += f"xen_collector_duration_seconds {time.perf_counter() - started}\n"
        return output

    def _fetch_rrd(self, host: str, session_ref: str):
        use_basic = self.cfg.rrd_auth == "basic" or host in self._basic_hosts
        try:
            return self._rrd_request(host, session_ref, use_basic)
        except urllib.error.HTTPError as e:
            if use_basic or e.code not in (401, 403):
                raise
            log(f"Host {host} rejected session authentication for rrd_updates; using Basic auth")
            self._basic_hosts.add(host)
            return self._rrd_request(host, session_ref, True)

    def _rrd_request(self, host: str, session_ref: str, basic: bool):
        cfg = self.cfg
        params = {
            "start": int(time.time() - 10),
            "json": "true",
            "host": "true",
            "cf": "AVERAGE",
        }
        if not basic:
            params["session_id"] = session_ref
        req = urllib.request.Request(
            f"https://{url_host(host)}/rrd_updates?{urllib.parse.urlencode(params)}"
        )
        if basic:
            token = base64.b64encode(f"{cfg.user}:{cfg.password}".encode("utf-8")).decode("utf-8")
            req.add_header("Authorization", "Basic " + token)
        with self._opener.open(req, timeout=cfg.timeout) as res:
            return pyjson5.decode_io(res)

    def _host_metrics(self, session: XenAPI.Session, host_ip: str, metrics) -> str:
        cfg = self.cfg
        names = self.names
        legends = [parse_legend(legend) for legend in metrics["meta"]["legend"]]
        values = metrics["data"][0]["values"]

        host_uuid = next((p.collector for p in legends if p.collector_type == "host"), None)
        if host_uuid is None:
            raise RuntimeError("Hostname or UUID not found in any retrieved data")
        host_name = names.hosts.get(host_uuid, host_uuid)

        lines = []
        for i, p in enumerate(legends):
            value = values[i]
            if value is None:
                continue

            if p.collector_type == "vm":
                labels = {
                    "vm": names.vm_name(session, p.collector),
                    "vm_uuid": p.collector,
                    "host": host_name,
                    "host_uuid": host_uuid,
                }
            elif p.collector_type == "host":
                labels = {"host": host_name, "host_uuid": host_uuid}
            else:
                labels = {p.collector_type: p.collector}

            if p.sr_uuid is not None:
                labels["sr"] = names.srs.get(p.sr_uuid, p.sr_uuid)
                labels["sr_uuid"] = p.sr_uuid
            if p.sr_short is not None:
                long_sr = names.resolve_sr(p.sr_short)
                if long_sr is None and cfg.halt_on_no_uuid:
                    raise Exception(f"Found no SRs starting with UUID {p.sr_short}")
                if long_sr is not None:
                    labels["sr"] = names.srs.get(long_sr, long_sr)
                    labels["sr_uuid"] = long_sr
            labels.update(p.static_labels)

            lines.append(
                f"xen_{ident(p.collector_type)}_{p.metric}{{{labels_text(labels)}}} {value}\n"
            )
        return "".join(lines)


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "xapi-metrics-bridge"
    sys_version = ""
    # Drop clients that stall mid-request so they cannot hold a thread forever.
    timeout = 30

    def do_GET(self):
        if urllib.parse.urlsplit(self.path).path != "/metrics":
            self.send_error(404)
            return
        try:
            body = self.server.collector.scrape().encode("utf-8")
        except Exception:
            print(traceback.format_exc(), flush=True)
            self.send_error(500)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def make_server(cfg: Config, collector: Collector) -> http.server.ThreadingHTTPServer:
    server = http.server.ThreadingHTTPServer((cfg.bind, cfg.port), Handler)
    server.collector = collector
    return server


def main() -> None:
    try:
        cfg = Config.from_env()
    except ConfigError as e:
        raise SystemExit(f"Configuration error: {e}")

    if not cfg.verify_ssl:
        log("WARNING: TLS verification is disabled; credentials can be intercepted by a network attacker")

    server = make_server(cfg, Collector(cfg))
    log(f"Listening on {cfg.bind}:{cfg.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
