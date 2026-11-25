from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.correlation.graph_engine import build_correlation_graph
from app.database.session import get_db
from app.models.auth import User
from app.models.detection import CorrelationEdge, CorrelationGraph
from app.models.ingestion import SecurityEvent

router = APIRouter(prefix="/correlation", tags=["Event Correlation"])


class RunCorrelationRequest(BaseModel):
    dataset_id: str
    name: str = "Temporal & Cross-Event Correlation"
    time_window_seconds: int = 300


@router.post("/run")
def run_correlation(
    payload: RunCorrelationRequest,
    _: User = Depends(require_roles(["admin", "analyst", "researcher"])),
    db: Session = Depends(get_db),
) -> dict:
    events = db.query(SecurityEvent).filter(SecurityEvent.dataset_id == payload.dataset_id).limit(500).all()
    if not events:
        raise HTTPException(status_code=404, detail="No events found for dataset")

    event_dicts = [
        {
            "id": e.id,
            "timestamp": e.timestamp,
            "event_type": e.event_type,
            "source_ip": e.source_ip,
            "destination_ip": e.destination_ip,
            "severity": e.severity,
            "normalized_fields": e.normalized_fields,
        }
        for e in events
    ]
    graph_data = build_correlation_graph(event_dicts, time_window_seconds=payload.time_window_seconds)

    cg = CorrelationGraph(
        dataset_id=payload.dataset_id,
        name=payload.name,
        time_window_seconds=payload.time_window_seconds,
        node_count=graph_data["node_count"],
        edge_count=graph_data["edge_count"],
        graph_metadata={"nodes": graph_data["nodes"], "summary": graph_data["summary"]},
    )
    db.add(cg)
    db.flush()

    for edge in graph_data["edges"]:
        db.add(
            CorrelationEdge(
                graph_id=cg.id,
                source_node=edge["source_node"],
                target_node=edge["target_node"],
                source_type=edge["source_type"],
                target_type=edge["target_type"],
                edge_type=edge["edge_type"],
                weight=edge["weight"],
                metadata_json=edge["metadata"],
            )
        )
    db.commit()

    return {"graph_id": cg.id, **graph_data}


@router.get("")
def list_graphs(_: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    graphs = db.query(CorrelationGraph).order_by(CorrelationGraph.created_at.desc()).limit(30).all()
    return {
        "items": [
            {
                "id": g.id,
                "dataset_id": g.dataset_id,
                "name": g.name,
                "time_window_seconds": g.time_window_seconds,
                "node_count": g.node_count,
                "edge_count": g.edge_count,
                "summary": (g.graph_metadata or {}).get("summary", {}),
                "created_at": g.created_at.isoformat(),
            }
            for g in graphs
        ]
    }


@router.get("/{graph_id}")
def get_graph(graph_id: str, _: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    cg = db.query(CorrelationGraph).filter(CorrelationGraph.id == graph_id).first()
    if not cg:
        raise HTTPException(status_code=404, detail="Correlation graph not found")
    edges = db.query(CorrelationEdge).filter(CorrelationEdge.graph_id == cg.id).all()
    return {
        "graph_id": cg.id,
        "dataset_id": cg.dataset_id,
        "name": cg.name,
        "time_window_seconds": cg.time_window_seconds,
        "node_count": cg.node_count,
        "edge_count": cg.edge_count,
        "nodes": (cg.graph_metadata or {}).get("nodes", []),
        "summary": (cg.graph_metadata or {}).get("summary", {}),
        "edges": [
            {
                "id": e.id,
                "source_node": e.source_node,
                "target_node": e.target_node,
                "source_type": e.source_type,
                "target_type": e.target_type,
                "edge_type": e.edge_type,
                "weight": e.weight,
                "metadata": e.metadata_json,
            }
            for e in edges
        ],
        "created_at": cg.created_at.isoformat(),
    }
