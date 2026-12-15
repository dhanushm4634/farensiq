"""
Deep sequence anomaly detector - the "Deep Learning" layer of ForensiQ-XAI.

This module adds exactly what the project's base MVP (and its own README,
section 10 "Future phases") explicitly deferred: a sequence/context-aware
deep model, on top of (not instead of) the existing Isolation Forest.

Architecture (mirrors the LSTM + Transformer framing used in the
ForensiQ-XAI reference literature on log-based anomaly detection):

    engineered per-event features (see features/feature_extraction.py)
        -> sliding windows of SEQ_LEN consecutive events (a "session")
        -> Linear input projection
        -> LSTM encoder            (captures *temporal* / sequential order)
        -> Multi-head self-attention over the LSTM outputs
                                    (captures *contextual* relationships
                                     between events in the same session -
                                     the "Transformer" half of the model)
        -> Linear decoder -> reconstruction of the window
        -> per-event anomaly score = reconstruction error (unsupervised,
           consistent with the rest of the pipeline: no labeled attack
           data is required or assumed)

The self-attention weights are the explainability (XAI) hook: for every
flagged event we surface *which other event in its session* it attended
to most strongly, turned into a human-readable reason string - the deep
model equivalent of the rule engine's "why flagged" reasons.

Training is intentionally lightweight and batch-local (same philosophy as
AnomalyDetector / Isolation Forest elsewhere in this codebase): a handful
of epochs on the current analysis batch, fast enough to run synchronously
inside POST /analysis/run?use_deep_learning=true. There is no
pretrained/foundation model and nothing is downloaded - this keeps the
project fully local, matching the base MVP's "no cloud services" rule.

If PyTorch is not installed, this module is simply unavailable and the
caller (pipeline.py) falls back to Isolation-Forest-only scoring with a
warning - it never crashes the pipeline.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

try:
    import torch
    from torch import nn

    TORCH_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only when torch isn't installed
    TORCH_AVAILABLE = False

# A session/window needs at least this many consecutive events for the
# sequence model to learn anything meaningful about ordering/context.
SEQ_LEN = 8
MIN_EVENTS_FOR_DL = SEQ_LEN * 2
D_MODEL = 32
N_HEADS = 4
EPOCHS = 20
LEARNING_RATE = 1e-2
RANDOM_SEED = 42


@dataclass
class DLResult:
    scores: np.ndarray            # shape (n_events,), in [0, 1], 1 = most anomalous
    explanations: list[str]       # one string per event (empty string = nothing notable)


if TORCH_AVAILABLE:

    class _LSTMAttentionAutoencoder(nn.Module):
        """LSTM (sequential) + multi-head self-attention (contextual) autoencoder."""

        def __init__(self, n_features: int, d_model: int = D_MODEL, n_heads: int = N_HEADS):
            super().__init__()
            self.input_proj = nn.Linear(n_features, d_model)
            self.lstm = nn.LSTM(d_model, d_model, batch_first=True)
            self.attn = nn.MultiheadAttention(d_model, n_heads, batch_first=True)
            self.norm = nn.LayerNorm(d_model)
            self.decoder = nn.Linear(d_model, n_features)

        def forward(self, x: "torch.Tensor"):
            # x: (batch, SEQ_LEN, n_features)
            h = self.input_proj(x)
            lstm_out, _ = self.lstm(h)  # temporal / sequential modelling
            attn_out, attn_weights = self.attn(
                lstm_out, lstm_out, lstm_out, need_weights=True, average_attn_weights=True
            )  # contextual self-attention across the session; attn_weights: (batch, SEQ_LEN, SEQ_LEN)
            ctx = self.norm(lstm_out + attn_out)
            reconstruction = self.decoder(ctx)
            return reconstruction, attn_weights


def _make_windows(matrix: np.ndarray, seq_len: int) -> np.ndarray:
    """Overlapping sliding windows: (n - seq_len + 1, seq_len, n_features)."""
    n = matrix.shape[0]
    if n < seq_len:
        return np.empty((0, seq_len, matrix.shape[1]))
    return np.stack([matrix[i : i + seq_len] for i in range(n - seq_len + 1)])


class DeepSequenceDetector:
    """
    Session-windowed LSTM + self-attention autoencoder, with the same
    "fit fresh on this batch" philosophy as AnomalyDetector (no persisted
    cross-session model yet - see README limitations).
    """

    def __init__(self):
        self.available = TORCH_AVAILABLE

    def fit_predict_explain(self, feature_df: pd.DataFrame) -> DLResult:
        """
        `feature_df` must already be ordered chronologically (same order
        as the events it was extracted from) - sequence order is the
        whole point of this model.

        Returns one score + one explanation string per row of
        `feature_df`. Events not covered by any full window (the very
        first/last few events once windows run out) get a neutral score
        and an empty explanation rather than a fabricated one.
        """
        n = len(feature_df)
        if not self.available or n < MIN_EVENTS_FOR_DL:
            return DLResult(scores=np.zeros(n), explanations=[""] * n)

        torch.manual_seed(RANDOM_SEED)

        columns = list(feature_df.columns)
        matrix = feature_df[columns].to_numpy(dtype=np.float32)

        mean = matrix.mean(axis=0, keepdims=True)
        std = matrix.std(axis=0, keepdims=True)
        std[std < 1e-6] = 1.0
        normalized = (matrix - mean) / std

        windows = _make_windows(normalized, SEQ_LEN)
        if windows.shape[0] == 0:
            return DLResult(scores=np.zeros(n), explanations=[""] * n)

        x = torch.tensor(windows, dtype=torch.float32)
        model = _LSTMAttentionAutoencoder(n_features=matrix.shape[1])
        optimizer = torch.optim.Adam(model.parameters(), lr=LEARNING_RATE)
        loss_fn = nn.MSELoss()

        model.train()
        for _ in range(EPOCHS):
            optimizer.zero_grad()
            recon, _ = model(x)
            loss = loss_fn(recon, x)
            loss.backward()
            optimizer.step()

        model.eval()
        with torch.no_grad():
            recon, attn_weights = model(x)
            # Per-window, per-timestep reconstruction error -> (n_windows, SEQ_LEN)
            err = ((recon - x) ** 2).mean(dim=-1).numpy()
            attn_weights = attn_weights.numpy()  # (n_windows, SEQ_LEN, SEQ_LEN)

        # Each event (except the first/last SEQ_LEN-1) is covered by several
        # overlapping windows; average its reconstruction error and keep
        # the single strongest attention link across all windows it appears in.
        event_errors: list[list[float]] = [[] for _ in range(n)]
        event_best_attn: list[tuple[float, int]] = [(-1.0, -1) for _ in range(n)]  # (weight, attended_to_event_idx)

        for w in range(windows.shape[0]):
            for t in range(SEQ_LEN):
                event_idx = w + t
                event_errors[event_idx].append(float(err[w, t]))

                row = attn_weights[w, t].copy()
                row[t] = -1.0  # ignore self-attention when looking for "attended most to"
                best_t = int(row.argmax())
                best_weight = float(attn_weights[w, t, best_t])
                if best_weight > event_best_attn[event_idx][0]:
                    event_best_attn[event_idx] = (best_weight, w + best_t)

        raw_scores = np.array(
            [np.mean(errs) if errs else 0.0 for errs in event_errors], dtype=np.float64
        )
        lo, hi = raw_scores.min(), raw_scores.max()
        scores = np.zeros(n) if hi - lo < 1e-9 else (raw_scores - lo) / (hi - lo)

        timestamps = feature_df.index if feature_df.index.name else None
        explanations: list[str] = []
        for i in range(n):
            if not event_errors[i]:
                explanations.append("")
                continue
            weight, linked_idx = event_best_attn[i]
            if scores[i] < 0.5 or weight < 0.15 or linked_idx < 0:
                explanations.append("")
                continue
            offset = linked_idx - i
            when = "an earlier event" if offset < 0 else ("a later event" if offset > 0 else "itself")
            explanations.append(
                f"Deep sequence model (LSTM+attention) flagged this event as contextually anomalous "
                f"within its session (reconstruction error {scores[i]:.2f}); it correlates most with "
                f"{when} in the same session (attention weight {weight:.2f})."
            )

        return DLResult(scores=scores, explanations=explanations)
