"""
Multi-source forensic correlation and incident reconstruction.

This is the piece the base MVP explicitly named as *not yet built* (its
README section 8: "This is not incident reconstruction/correlation;
that's a later phase"). ForensiQ-XAI implements that phase here.

Design (a graph-neural-network-*inspired*, dependency-light approach -
see the note below on why a full torch-geometric GNN is not used):

1. Build an undirected graph where every analyzed event is a node.
   Two events are connected by an edge when they share a forensic
   "entity" - the same user, host/computer, process name, source IP,
   destination IP, or destination port - AND fall within a bounded time
   window of each other. This is exactly the kind of cross-log linkage
   described in the project's reference literature ("GNNs depict logs
   as interconnected graphs ... facilitates identification of
   coordinated multi-stage attacks").

2. Risk is then *propagated* across edges for a small, fixed number of
   iterations (`correlated_score = own risk + alpha * mean(neighbors)`),
   a simple, transparent stand-in for GNN message passing. A lone
   medium-risk event sitting next to several other medium/high-risk
   events (same user, same host, close in time) gets pulled up - this is
   what lets the engine surface *multi-step* incidents that no single
   rule or single-event score would catch.

3. Connected components of the graph (after dropping very weak edges)
   become "incidents": a reconstructed, chronologically ordered cluster
   of correlated events across however many log sources contributed to
   it, with a short auto-generated narrative and the shared entities
   that tie it together.

Note on "GNN": the reference paper trains a learned Graph Neural
Network (e.g. with torch-geometric). This module implements the same
idea - represent logs as a graph and propagate information across
edges to find coordinated activity - without that extra heavy
dependency, so the project stays installable with just `networkx` +
`numpy`. Swapping in a trained GNN later only requires replacing
`_propagate_risk()`; the graph-construction and clustering logic above
it stays the same.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

import networkx as nx

# Entities that, when shared between two events, count as a forensic link.
_ENTITY_FIELDS = ["user", "computer", "process_name", "source_ip", "destination_ip", "destination_port"]

# Events further apart than this are never linked, even if they share an entity -
# correlation is about a plausible single incident, not "this user, ever".
TIME_WINDOW_SECONDS = 2 * 60 * 60  # 2 hours

# Risk-propagation (message passing) parameters.
PROPAGATION_ITERATIONS = 2
PROPAGATION_ALPHA = 0.35

# A cluster must clear this correlated-risk bar, and contain at least one
# event at or above MIN_MEMBER_RISK_LEVEL, to be reported as an "incident"
# rather than incidental, low-value noise.
MIN_INCIDENT_SCORE = 25.0
MIN_MEMBER_RISK_LEVELS = {"HIGH", "CRITICAL"}


@dataclass
class IncidentEvent:
    id: int
    timestamp: str
    event_type: str
    risk_score: float
    risk_level: str | None
    correlated_score: float
    user: str | None
    computer: str | None
    process_name: str | None
    source_ip: str | None
    destination_ip: str | None
    log_source: str | None
    operating_system: str | None


@dataclass
class Incident:
    incident_id: str
    events: list[IncidentEvent]
    shared_entities: dict = field(default_factory=dict)
    max_risk_level: str | None = None
    correlated_score: float = 0.0
    narrative: str = ""
    sources_involved: list[str] = field(default_factory=list)


def _epoch(ts: str) -> float | None:
    try:
        return datetime.fromisoformat(ts).timestamp()
    except (TypeError, ValueError):
        return None


def _shared_entity(a, b) -> str | None:
    for field_name in _ENTITY_FIELDS:
        va, vb = getattr(a, field_name, None), getattr(b, field_name, None)
        if va is not None and va == vb and str(va).strip():
            return field_name
    return None


def build_correlation_graph(events: list) -> nx.Graph:
    """
    `events` is a list of DB rows (duck-typed: needs .id, .timestamp,
    .risk_score and the fields in _ENTITY_FIELDS). Builds the forensic
    correlation graph described in the module docstring.
    """
    g = nx.Graph()
    times = {}
    for e in events:
        g.add_node(e.id, event=e)
        times[e.id] = _epoch(e.timestamp)

    n = len(events)
    for i in range(n):
        for j in range(i + 1, n):
            a, b = events[i], events[j]
            ta, tb = times[a.id], times[b.id]
            if ta is None or tb is None or abs(ta - tb) > TIME_WINDOW_SECONDS:
                continue
            shared = _shared_entity(a, b)
            if shared is None:
                continue
            # Closer in time -> slightly stronger link; always > 0.
            time_factor = 1.0 - min(abs(ta - tb) / TIME_WINDOW_SECONDS, 1.0)
            weight = 0.5 + 0.5 * time_factor
            g.add_edge(a.id, b.id, weight=weight, via=shared)

    return g


def _propagate_risk(g: nx.Graph) -> dict:
    """Simple diffusion over the graph - the GNN-inspired message-passing step."""
    scores = {n: float(data["event"].risk_score or 0.0) for n, data in g.nodes(data=True)}
    current = dict(scores)
    for _ in range(PROPAGATION_ITERATIONS):
        nxt = {}
        for node in g.nodes():
            neighbors = list(g.neighbors(node))
            if not neighbors:
                nxt[node] = current[node]
                continue
            neighbor_avg = sum(current[nb] for nb in neighbors) / len(neighbors)
            nxt[node] = min(100.0, current[node] + PROPAGATION_ALPHA * neighbor_avg)
        current = nxt
    return current


def _narrative_for(member_events: list[IncidentEvent]) -> str:
    ordered = sorted(member_events, key=lambda e: e.timestamp)
    steps = []
    for e in ordered:
        who = e.user or e.computer or e.process_name or "unknown actor"
        steps.append(f"{e.event_type} ({who})")
    # Keep it short and readable - a timeline summary, not a full report.
    if len(steps) > 6:
        steps = steps[:3] + ["…"] + steps[-2:]
    return " -> ".join(steps)


def reconstruct_incidents(events: list) -> list[Incident]:
    """
    Build the correlation graph, propagate risk across it, and return
    one Incident per qualifying connected component, each with its
    member events ordered chronologically (the "reconstruction").
    """
    analyzed = [e for e in events if e.risk_score is not None]
    if len(analyzed) < 2:
        return []

    g = build_correlation_graph(analyzed)
    correlated_scores = _propagate_risk(g)

    incidents: list[Incident] = []
    for idx, component in enumerate(nx.connected_components(g)):
        if len(component) < 2:
            continue  # a cluster of one is not a "correlated" incident

        member_ids = list(component)
        members_raw = [g.nodes[nid]["event"] for nid in member_ids]
        has_high_risk_member = any((m.risk_level in MIN_MEMBER_RISK_LEVELS) for m in members_raw)
        cluster_score = max(correlated_scores[nid] for nid in member_ids)
        if cluster_score < MIN_INCIDENT_SCORE or not has_high_risk_member:
            continue

        incident_events = [
            IncidentEvent(
                id=m.id,
                timestamp=m.timestamp,
                event_type=m.event_type,
                risk_score=m.risk_score or 0.0,
                risk_level=m.risk_level,
                correlated_score=round(correlated_scores[m.id], 1),
                user=m.user,
                computer=m.computer,
                process_name=m.process_name,
                source_ip=m.source_ip,
                destination_ip=m.destination_ip,
                log_source=m.log_source,
                operating_system=m.operating_system,
            )
            for m in members_raw
        ]
        incident_events.sort(key=lambda e: e.timestamp)

        shared_entities: dict[str, set] = {f: set() for f in _ENTITY_FIELDS}
        for m in members_raw:
            for f in _ENTITY_FIELDS:
                v = getattr(m, f, None)
                if v is not None and str(v).strip():
                    shared_entities[f].add(v)
        shared_entities = {f: sorted(vals) for f, vals in shared_entities.items() if len(vals) <= 3 and vals}

        levels_present = {e.risk_level for e in incident_events if e.risk_level}
        max_level = next((lvl for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if lvl in levels_present), None)

        incidents.append(
            Incident(
                incident_id=f"incident-{idx}-{member_ids[0]}",
                events=incident_events,
                shared_entities=shared_entities,
                max_risk_level=max_level,
                correlated_score=round(cluster_score, 1),
                narrative=_narrative_for(incident_events),
                sources_involved=sorted({e.operating_system or e.log_source or "Unknown" for e in incident_events}),
            )
        )

    incidents.sort(key=lambda i: i.correlated_score, reverse=True)
    return incidents
