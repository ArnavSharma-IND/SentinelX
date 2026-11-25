from collections import defaultdict
from datetime import datetime
from typing import Any
import networkx as nx

from app.dual_channel.processor import process_dual_channel


def build_correlation_graph(
    events: list[dict[str, Any]],
    time_window_seconds: int = 300,
) -> dict[str, Any]:
    """
    Build a NetworkX correlation graph across events, IPs, and sessions.
    Preserves the distinction between correlation and causation.
    """
    g = nx.MultiDiGraph()
    ip_to_events: dict[str, list[str]] = defaultdict(list)
    dst_to_events: dict[str, list[str]] = defaultdict(list)
    session_to_events: dict[str, list[str]] = defaultdict(list)

    sorted_events = sorted(
        events,
        key=lambda e: e.get("timestamp") or datetime.min,
    )

    edges_out: list[dict[str, Any]] = []
    injection_events: list[str] = []

    for ev in sorted_events:
        eid = str(ev["id"])
        g.add_node(
            eid,
            node_type="event",
            event_type=ev.get("event_type"),
            severity=ev.get("severity"),
            timestamp=ev["timestamp"].isoformat() if ev.get("timestamp") else None,
        )
        src_ip = ev.get("source_ip")
        dst_ip = ev.get("destination_ip")
        norm = ev.get("normalized_fields") or {}
        sess = norm.get("session_id") or norm.get("user") or norm.get("username")

        if src_ip:
            ip_node = f"ip:{src_ip}"
            g.add_node(ip_node, node_type="ip", label=src_ip)
            g.add_edge(ip_node, eid, edge_type="shared_source_ip", weight=1.0)
            edges_out.append(
                {
                    "source_node": ip_node,
                    "target_node": eid,
                    "source_type": "ip",
                    "target_type": "event",
                    "edge_type": "shared_source_ip",
                    "weight": 1.0,
                    "metadata": {"note": "Correlation only; not proof of causation"},
                }
            )
            ip_to_events[src_ip].append(eid)

        if dst_ip:
            dst_node = f"ip:{dst_ip}"
            g.add_node(dst_node, node_type="ip", label=dst_ip)
            g.add_edge(eid, dst_node, edge_type="shared_destination_ip", weight=1.0)
            edges_out.append(
                {
                    "source_node": eid,
                    "target_node": dst_node,
                    "source_type": "event",
                    "target_type": "ip",
                    "edge_type": "shared_destination_ip",
                    "weight": 1.0,
                    "metadata": {},
                }
            )
            dst_to_events[dst_ip].append(eid)

        if sess and str(sess) != "-":
            s_node = f"session:{sess}"
            g.add_node(s_node, node_type="session", label=str(sess))
            g.add_edge(s_node, eid, edge_type="same_session", weight=1.0)
            edges_out.append(
                {
                    "source_node": s_node,
                    "target_node": eid,
                    "source_type": "session",
                    "target_type": "event",
                    "edge_type": "same_session",
                    "weight": 1.0,
                    "metadata": {},
                }
            )
            session_to_events[str(sess)].append(eid)

        pkt = process_dual_channel(eid, norm)
        if pkt.channel_b.contamination_score > 0:
            injection_events.append(eid)

    # Temporal succession edges within time_window_seconds
    for i in range(len(sorted_events) - 1):
        e1 = sorted_events[i]
        e2 = sorted_events[i + 1]
        t1, t2 = e1.get("timestamp"), e2.get("timestamp")
        if t1 and t2:
            delta = (t2 - t1).total_seconds()
            if 0 <= delta <= time_window_seconds:
                g.add_edge(str(e1["id"]), str(e2["id"]), edge_type="temporal_succession", weight=1.0)
                edges_out.append(
                    {
                        "source_node": str(e1["id"]),
                        "target_node": str(e2["id"]),
                        "source_type": "event",
                        "target_type": "event",
                        "edge_type": "temporal_succession",
                        "weight": round(max(0.1, 1.0 - delta / max(time_window_seconds, 1)), 3),
                        "metadata": {"delta_seconds": delta},
                    }
                )

    # Cross-event injection stitching indicator
    for i in range(len(injection_events) - 1):
        e1_id, e2_id = injection_events[i], injection_events[i + 1]
        g.add_edge(e1_id, e2_id, edge_type="cross_event_injection_indicator", weight=0.9)
        edges_out.append(
            {
                "source_node": e1_id,
                "target_node": e2_id,
                "source_type": "event",
                "target_type": "event",
                "edge_type": "cross_event_injection_indicator",
                "weight": 0.9,
                "metadata": {"indicator": "distributed_channel_b_contamination"},
            }
        )

    nodes_out = [
        {"id": str(n), **{k: v for k, v in attrs.items()}}
        for n, attrs in g.nodes(data=True)
    ]
    return {
        "node_count": g.number_of_nodes(),
        "edge_count": len(edges_out),
        "nodes": nodes_out,
        "edges": edges_out,
        "summary": {
            "unique_source_ips": len(ip_to_events),
            "unique_destination_ips": len(dst_to_events),
            "unique_sessions": len(session_to_events),
            "contaminated_events": len(injection_events),
            "causal_disclaimer": "Edges indicate statistical/temporal correlation, not confirmed causation.",
        },
    }
