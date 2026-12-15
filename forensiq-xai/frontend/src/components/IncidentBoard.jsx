import { useState } from 'react';
import RiskBadge from './RiskBadge';
import Icon from './Icon';
import { formatDateTime } from '../format';
import './IncidentBoard.css';

// A small inline SVG rendering of the correlation graph for one incident:
// events laid out on a circle, connected in chronological order, colored by
// risk level. This is a lightweight, dependency-free stand-in for a force
// graph — it visually communicates "these events are linked", which is the
// point (see backend/app/correlation/incident_graph.py).
function MiniGraph({ events }) {
  const n = events.length;
  const size = 120;
  const r = 44;
  const cx = size / 2;
  const cy = size / 2;
  const points = events.map((_, i) => {
    const angle = (2 * Math.PI * i) / n - Math.PI / 2;
    return [cx + r * Math.cos(angle), cy + r * Math.sin(angle)];
  });

  return (
    <svg className="incident-graph" viewBox={`0 0 ${size} ${size}`} role="img" aria-label="Correlated event graph">
      {points.map(([x1, y1], i) => {
        if (i === n - 1) return null;
        const [x2, y2] = points[i + 1];
        return <line key={i} x1={x1} y1={y1} x2={x2} y2={y2} className="incident-graph__edge" />;
      })}
      {points.map(([x, y], i) => (
        <circle
          key={i}
          cx={x}
          cy={y}
          r={7}
          className={`incident-graph__node incident-graph__node--${(events[i].risk_level || 'low').toLowerCase()}`}
        >
          <title>{`${events[i].event_type} — ${formatDateTime(events[i].timestamp)}`}</title>
        </circle>
      ))}
    </svg>
  );
}

function IncidentCard({ incident }) {
  const [open, setOpen] = useState(false);
  const entityEntries = Object.entries(incident.shared_entities || {});

  return (
    <div className="incident-card">
      <button className="incident-card__header" onClick={() => setOpen((v) => !v)} aria-expanded={open}>
        <Icon name={open ? 'chevronDown' : 'chevron'} size={16} />
        <MiniGraph events={incident.events} />
        <div className="incident-card__summary">
          <div className="incident-card__title-row">
            <RiskBadge level={incident.max_risk_level} />
            <span className="incident-card__score">correlated score {incident.correlated_score}</span>
            <span className="incident-card__count">{incident.event_count} linked events</span>
          </div>
          <div className="incident-card__narrative">{incident.narrative}</div>
          {entityEntries.length > 0 && (
            <div className="incident-card__entities">
              {entityEntries.map(([field, values]) => (
                <span key={field} className="incident-card__entity-chip">
                  {field.replace(/_/g, ' ')}: <strong>{values.join(', ')}</strong>
                </span>
              ))}
            </div>
          )}
        </div>
      </button>

      {open && (
        <ol className="incident-card__timeline">
          {incident.events.map((e) => (
            <li key={e.id} className="incident-card__step">
              <RiskBadge level={e.risk_level} size="sm" />
              <span className="incident-card__step-time">{formatDateTime(e.timestamp)}</span>
              <span className="incident-card__step-type">{e.event_type}</span>
              <span className="incident-card__step-who">
                {[e.user, e.computer, e.process_name].filter(Boolean).join(' · ') || '—'}
              </span>
              <span className="incident-card__step-source">{e.operating_system || e.log_source}</span>
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}

// Reconstructed, graph-correlated incidents — distinct from the plain
// chronological Timeline component: this groups events across log sources
// into a single storyline when they share forensic entities (user/host/
// process/IP) within a time window, with risk propagated across the graph.
export default function IncidentBoard({ incidents, loading }) {
  return (
    <section className="panel incident-board" aria-label="Reconstructed incidents">
      <div className="incident-board__header">
        <h2>Reconstructed incidents</h2>
        <p className="incident-board__subtitle">
          Multi-source correlation: events linked by shared user/host/process/IP and clustered into a single storyline.
        </p>
      </div>
      {loading ? (
        <div className="incident-board__empty">Loading…</div>
      ) : !incidents || incidents.length === 0 ? (
        <div className="incident-board__empty">
          No correlated multi-event incidents in this scope yet. Run analysis on a batch with several related
          high-risk events (e.g. the demo dataset's attack storyline) to see one reconstructed here.
        </div>
      ) : (
        <div className="incident-board__list">
          {incidents.map((incident) => (
            <IncidentCard key={incident.incident_id} incident={incident} />
          ))}
        </div>
      )}
    </section>
  );
}
