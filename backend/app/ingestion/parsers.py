import csv
import hashlib
import io
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from drain3 import TemplateMiner
from drain3.template_miner_config import TemplateMinerConfig

APACHE_NGINX_RE = re.compile(
    r'^(?P<source_ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<url>\S+)\s+(?P<http_version>[^"]+)"\s+'
    r'(?P<status_code>\d{3})\s+(?P<bytes_sent>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
)

SYSLOG_RE = re.compile(
    r'^(?:<(?P<pri>\d+)>)?(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+'
    r'(?P<host>\S+)\s+(?P<process>[^\[:]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$'
)


def _create_drain_miner() -> TemplateMiner:
    cfg = TemplateMinerConfig()
    cfg.profiling_enabled = False
    return TemplateMiner(config=cfg)


_drain_miner = _create_drain_miner()


@dataclass
class ParsedRecord:
    timestamp: Optional[datetime]
    event_type: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    severity: str = "info"
    event_message: Optional[str] = None
    raw_payload: str = ""
    normalized_fields: dict[str, Any] = field(default_factory=dict)
    parser_metadata: dict[str, Any] = field(default_factory=dict)
    is_malformed: bool = False
    label: Optional[str] = None

    @property
    def integrity_hash(self) -> str:
        return hashlib.sha256(self.raw_payload.encode("utf-8", errors="replace")).hexdigest()


def parse_timestamp(val: Any) -> Optional[datetime]:
    if val is None or val == "":
        return None
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    s = str(val).strip()
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%d/%b/%Y:%H:%M:%S %z",
        "%b %d %H:%M:%S",
    ):
        try:
            dt = datetime.strptime(s, fmt)
            if dt.year == 1900:
                dt = dt.replace(year=datetime.now(timezone.utc).year)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _safe_int(val: Any) -> Optional[int]:
    try:
        if val is None or val == "" or val == "-":
            return None
        return int(float(val))
    except (ValueError, TypeError):
        return None


def _extract_drain_template(message: Optional[str]) -> dict[str, Any]:
    if not message:
        return {}
    result = _drain_miner.add_log_message(message)
    return {
        "drain_cluster_id": result.get("cluster_id"),
        "drain_template": result.get("template_mined"),
    }


def _normalize_dict_record(row: dict[str, Any], raw_str: str, fmt: str) -> ParsedRecord:
    lower_map = {str(k).strip().lower().replace(" ", "_"): v for k, v in row.items()}
    ts = parse_timestamp(
        lower_map.get("timestamp")
        or lower_map.get("time")
        or lower_map.get("@timestamp")
        or lower_map.get("datetime")
        or lower_map.get("timecreated")
    )
    src_ip = lower_map.get("source_ip") or lower_map.get("src_ip") or lower_map.get("srcip") or lower_map.get("client_ip")
    dst_ip = lower_map.get("destination_ip") or lower_map.get("dst_ip") or lower_map.get("dstip") or lower_map.get("server_ip")
    src_port = _safe_int(lower_map.get("source_port") or lower_map.get("src_port") or lower_map.get("sport"))
    dst_port = _safe_int(lower_map.get("destination_port") or lower_map.get("dst_port") or lower_map.get("dport"))
    proto = lower_map.get("protocol") or lower_map.get("proto")
    severity = str(lower_map.get("severity") or lower_map.get("level") or "info").lower()
    event_type = str(lower_map.get("event_type") or lower_map.get("eventid") or lower_map.get("action") or fmt)
    msg = lower_map.get("event_message") or lower_map.get("message") or lower_map.get("msg") or lower_map.get("url")
    label = lower_map.get("label") or lower_map.get("attack_cat")
    drain_meta = _extract_drain_template(str(msg) if msg else None)

    return ParsedRecord(
        timestamp=ts,
        event_type=event_type[:64],
        source_ip=str(src_ip)[:64] if src_ip else None,
        destination_ip=str(dst_ip)[:64] if dst_ip else None,
        source_port=src_port,
        destination_port=dst_port,
        protocol=str(proto)[:32] if proto else None,
        severity=severity[:32],
        event_message=str(msg) if msg is not None else None,
        raw_payload=raw_str,
        normalized_fields=lower_map,
        parser_metadata={"parser": fmt, **drain_meta},
        is_malformed=False,
        label=str(label)[:64] if label is not None and str(label) != "" else None,
    )


def detect_format(filename: str, content: str) -> str:
    ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    if ext == "csv":
        return "csv"
    if ext == "jsonl" or ext == "ndjson":
        return "jsonl"
    if ext == "json":
        return "json"
    first_line = next((line.strip() for line in content.splitlines() if line.strip()), "")
    if first_line.startswith("{"):
        return "jsonl"
    if first_line.startswith("["):
        return "json"
    if APACHE_NGINX_RE.match(first_line):
        return "nginx_apache"
    if SYSLOG_RE.match(first_line):
        return "syslog"
    return "plaintext"


def parse_content(content: str, fmt: str) -> list[ParsedRecord]:
    records: list[ParsedRecord] = []
    if fmt == "csv":
        reader = csv.DictReader(io.StringIO(content))
        for row in reader:
            raw_str = json.dumps(row, default=str)
            try:
                records.append(_normalize_dict_record(dict(row), raw_str, "csv"))
            except Exception as exc:
                records.append(
                    ParsedRecord(
                        timestamp=None,
                        event_type="malformed",
                        raw_payload=raw_str,
                        parser_metadata={"parser": "csv", "error": str(exc)},
                        is_malformed=True,
                    )
                )
        return records

    if fmt == "json":
        try:
            data = json.loads(content)
            items = data if isinstance(data, list) else data.get("events", data.get("records", [data]))
            for item in items:
                raw_str = json.dumps(item, default=str)
                if isinstance(item, dict):
                    records.append(_normalize_dict_record(item, raw_str, "json"))
                else:
                    records.append(
                        ParsedRecord(
                            timestamp=None,
                            event_type="malformed",
                            raw_payload=raw_str,
                            parser_metadata={"parser": "json", "error": "Non-object JSON record"},
                            is_malformed=True,
                        )
                    )
        except json.JSONDecodeError as exc:
            records.append(
                ParsedRecord(
                    timestamp=None,
                    event_type="malformed",
                    raw_payload=content[:4096],
                    parser_metadata={"parser": "json", "error": str(exc)},
                    is_malformed=True,
                )
            )
        return records

    for line in content.splitlines():
        raw_line = line.strip()
        if not raw_line:
            continue
        if fmt == "jsonl":
            try:
                obj = json.loads(raw_line)
                if isinstance(obj, dict):
                    records.append(_normalize_dict_record(obj, raw_line, "jsonl"))
                else:
                    raise ValueError("JSONL line is not an object")
            except Exception as exc:
                records.append(
                    ParsedRecord(
                        timestamp=None,
                        event_type="malformed",
                        raw_payload=raw_line,
                        parser_metadata={"parser": "jsonl", "error": str(exc)},
                        is_malformed=True,
                    )
                )
        elif fmt in ("nginx_apache", "apache", "nginx"):
            m = APACHE_NGINX_RE.match(raw_line)
            if m:
                d = m.groupdict()
                status = _safe_int(d.get("status_code")) or 200
                sev = "high" if status >= 500 else ("medium" if status >= 400 else "info")
                norm = {
                    "source_ip": d.get("source_ip"),
                    "user": d.get("user"),
                    "timestamp": d.get("timestamp"),
                    "method": d.get("method"),
                    "url": d.get("url"),
                    "http_version": d.get("http_version"),
                    "status_code": status,
                    "bytes_sent": _safe_int(d.get("bytes_sent")) or 0,
                    "referer": d.get("referer"),
                    "user_agent": d.get("user_agent"),
                }
                records.append(
                    ParsedRecord(
                        timestamp=parse_timestamp(d.get("timestamp")),
                        event_type="http_access",
                        source_ip=d.get("source_ip"),
                        protocol="HTTP",
                        severity=sev,
                        event_message=f"{d.get('method')} {d.get('url')} -> {status}",
                        raw_payload=raw_line,
                        normalized_fields=norm,
                        parser_metadata={"parser": "nginx_apache", **_extract_drain_template(d.get("url"))},
                    )
                )
            else:
                records.append(
                    ParsedRecord(
                        timestamp=None,
                        event_type="malformed",
                        raw_payload=raw_line,
                        parser_metadata={"parser": "nginx_apache", "error": "Regex mismatch"},
                        is_malformed=True,
                    )
                )
        elif fmt == "syslog":
            m = SYSLOG_RE.match(raw_line)
            if m:
                d = m.groupdict()
                msg = d.get("message", "")
                records.append(
                    ParsedRecord(
                        timestamp=parse_timestamp(d.get("timestamp")),
                        event_type="syslog",
                        severity="warning" if "fail" in msg.lower() or "error" in msg.lower() else "info",
                        event_message=msg,
                        raw_payload=raw_line,
                        normalized_fields=d,
                        parser_metadata={"parser": "syslog", **_extract_drain_template(msg)},
                    )
                )
            else:
                records.append(
                    ParsedRecord(
                        timestamp=None,
                        event_type="malformed",
                        raw_payload=raw_line,
                        parser_metadata={"parser": "syslog", "error": "Regex mismatch"},
                        is_malformed=True,
                    )
                )
        else:
            records.append(
                ParsedRecord(
                    timestamp=None,
                    event_type="plaintext",
                    severity="info",
                    event_message=raw_line,
                    raw_payload=raw_line,
                    normalized_fields={"message": raw_line},
                    parser_metadata={"parser": "plaintext", **_extract_drain_template(raw_line)},
                )
            )
    return records
