from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class DatasetAdapterSpec:
    adapter_id: str
    name: str
    url: str
    license_note: str
    has_native_injection_labels: bool
    channel_a_fields: list[str]
    channel_b_fields: list[str]
    label_field: str


DATASET_ADAPTERS: dict[str, DatasetAdapterSpec] = {
    "cicids2017": DatasetAdapterSpec(
        adapter_id="cicids2017",
        name="CICIDS2017",
        url="https://www.unb.ca/cic/datasets/ids-2017.html",
        license_note="Academic/research use; cite Sharafaldin et al. (2018).",
        has_native_injection_labels=False,
        channel_a_fields=["destination_port", "flow_duration", "total_fwd_packets", "total_length_of_fwd_packets"],
        channel_b_fields=["event_message"],
        label_field="label",
    ),
    "unsw_nb15": DatasetAdapterSpec(
        adapter_id="unsw_nb15",
        name="UNSW-NB15",
        url="https://research.unsw.edu.au/projects/unsw-nb15-dataset",
        license_note="Academic/research use; cite Moustafa & Slay (2015).",
        has_native_injection_labels=False,
        channel_a_fields=["source_port", "destination_port", "protocol", "bytes_sent", "bytes_received"],
        channel_b_fields=["event_message"],
        label_field="attack_cat",
    ),
    "loghub": DatasetAdapterSpec(
        adapter_id="loghub",
        name="LogHub",
        url="https://github.com/logpai/loghub",
        license_note="MIT / dataset-specific; cite Zhu et al. (2023).",
        has_native_injection_labels=False,
        channel_a_fields=["timestamp", "severity", "pid"],
        channel_b_fields=["message", "event_message"],
        label_field="label",
    ),
    "hdfs": DatasetAdapterSpec(
        adapter_id="hdfs",
        name="HDFS Log Dataset",
        url="https://github.com/logpai/loghub",
        license_note="Research use; cite Xu et al. (2009).",
        has_native_injection_labels=False,
        channel_a_fields=["timestamp", "pid", "event_type"],
        channel_b_fields=["message"],
        label_field="label",
    ),
    "loginject_1_0": DatasetAdapterSpec(
        adapter_id="loginject_1_0",
        name="LogInject-1.0",
        url="https://zenodo.org/records/20436935",
        license_note="Check Zenodo record license before redistribution.",
        has_native_injection_labels=True,
        channel_a_fields=["timestamp", "source_ip", "status_code"],
        channel_b_fields=["user_agent", "url", "event_message"],
        label_field="injection_label",
    ),
    "ait_lds": DatasetAdapterSpec(
        adapter_id="ait_lds",
        name="AIT-LDS",
        url="https://github.com/ait-aecid/ait-log-data",
        license_note="CC BY-NC-SA 4.0; cite Landauer et al.",
        has_native_injection_labels=False,
        channel_a_fields=["timestamp", "source_ip", "destination_port", "status_code"],
        channel_b_fields=["user_agent", "url", "message"],
        label_field="label",
    ),
    "user_supplied": DatasetAdapterSpec(
        adapter_id="user_supplied",
        name="User-Supplied Dataset",
        url="local://upload",
        license_note="User-provided; verify internal governance.",
        has_native_injection_labels=False,
        channel_a_fields=["source_ip", "destination_ip", "source_port", "destination_port", "protocol", "status_code"],
        channel_b_fields=["user_agent", "url", "event_message", "message"],
        label_field="label",
    ),
}


def list_adapters() -> list[dict[str, Any]]:
    return [
        {
            "adapter_id": a.adapter_id,
            "name": a.name,
            "url": a.url,
            "license_note": a.license_note,
            "has_native_injection_labels": a.has_native_injection_labels,
            "channel_a_fields": a.channel_a_fields,
            "channel_b_fields": a.channel_b_fields,
        }
        for a in DATASET_ADAPTERS.values()
    ]
