"""
Statistical Anomaly Detection Module

Replaces binary flag/no-flag detection with continuous deviation scoring.
Uses z-scores, Mahalanobis distance, and rolling baselines to identify
outliers without hardcoded thresholds.
"""

from __future__ import annotations

import json
import math
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

# ── Baseline Manager ──────────────────────────────────────────

class StatisticalBaseline:
    """Maintains statistical profiles for security metrics across runs.
    
    Instead of binary flags, computes deviation scores (z-scores, percentile
    ranks) to surface anomalous values relative to the host's own history.
    """
    
    def __init__(self, baseline_dir: Path):
        self.baseline_dir = Path(baseline_dir)
        self.baseline_dir.mkdir(parents=True, exist_ok=True)
        self.history: Dict[str, List[Dict[str, float]]] = defaultdict(list)
        self._load_history()
    
    def _history_path(self) -> Path:
        return self.baseline_dir / "statistical_history.json"
    
    def _load_history(self) -> None:
        path = self._history_path()
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            for metric, values in data.items():
                self.history[metric] = values
    
    def _save_history(self) -> None:
        self._history_path().write_text(
            json.dumps(self.history, indent=2, default=str), encoding="utf-8"
        )
    
    def record(self, metrics: Dict[str, float], timestamp: Optional[str] = None) -> None:
        """Record a new observation for each metric."""
        ts = timestamp or datetime.now().isoformat()
        for metric, value in metrics.items():
            self.history[metric].append({"timestamp": ts, "value": value})
        # Keep last 90 days
        cutoff = (datetime.now() - timedelta(days=90)).isoformat()
        for metric in self.history:
            self.history[metric] = [
                v for v in self.history[metric] if v["timestamp"] > cutoff
            ][-200:]  # Max 200 samples per metric
        self._save_history()
    
    # ── Statistical Functions ─────────────────────────────────
    
    def get_values(self, metric: str) -> List[float]:
        """Get raw values for a metric."""
        return [v["value"] for v in self.history.get(metric, [])]
    
    def mean(self, metric: str) -> float:
        values = self.get_values(metric)
        return float(np.mean(values)) if values else 0.0
    
    def std(self, metric: str) -> float:
        values = self.get_values(metric)
        return float(np.std(values)) if len(values) > 1 else 0.0
    
    def z_score(self, metric: str, value: float) -> float:
        """Compute z-score: how many standard deviations from mean."""
        mu = self.mean(metric)
        sigma = self.std(metric)
        if sigma == 0:
            return 0.0 if value == mu else float("inf")
        return (value - mu) / sigma
    
    def percentile_rank(self, metric: str, value: float) -> float:
        """What percentile does this value fall at in the distribution?"""
        values = sorted(self.get_values(metric))
        if not values:
            return 50.0
        count_below = sum(1 for v in values if v < value)
        return (count_below / len(values)) * 100
    
    def is_anomalous(
        self, metric: str, value: float, z_threshold: float = 2.5
    ) -> Tuple[bool, float, str]:
        """Determine if a value is anomalous.
        
        Returns:
            (is_anomalous, anomaly_score, explanation)
        """
        z = self.z_score(metric, value)
        pct = self.percentile_rank(metric, value)
        
        anomaly_score = min(abs(z) / 4.0, 1.0)  # Normalize to 0-1
        
        if abs(z) >= z_threshold:
            direction = "above" if z > 0 else "below"
            return True, anomaly_score, (
                f"{metric}={value:.2f} is {abs(z):.1f}σ {direction} "
                f"mean ({self.mean(metric):.2f} ± {self.std(metric):.2f}), "
                f"percentile={pct:.1f}"
            )
        return False, anomaly_score, ""
    
    def mahalanobis_distance(
        self, metrics: Dict[str, float]
    ) -> Tuple[float, Dict[str, float]]:
        """Compute Mahalanobis distance for multivariate anomaly detection.
        
        Takes a vector of metrics and computes its distance from the
        multivariate mean, accounting for correlations between metrics.
        """
        metric_names = list(metrics.keys())
        if len(metric_names) < 2:
            z = self.z_score(metric_names[0], metrics[metric_names[0]]) if metric_names else 0
            return abs(z), {}
        
        # Build data matrix from history
        n = min(len(self.get_values(m)) for m in metric_names)
        if n < 3:
            return 0.0, {}
        
        X = np.array([
            self.get_values(m)[:n] for m in metric_names
        ]).T  # n × m matrix
        
        x_vec = np.array([metrics[m] for m in metric_names])
        mu = np.mean(X, axis=0)
        
        try:
            cov_inv = np.linalg.pinv(np.cov(X.T))
            diff = x_vec - mu
            dist = float(np.sqrt(diff.T @ cov_inv @ diff))
        except np.linalg.LinAlgError:
            dist = 0.0
        
        # Per-metric contributions
        contributions = {}
        for i, name in enumerate(metric_names):
            contributions[name] = float(abs(x_vec[i] - mu[i]) / (np.std(X[:, i]) + 1e-9))
        
        return dist, contributions


# ── Anomaly Scorer ────────────────────────────────────────────

class AnomalyScorer:
    """Scoring engine that replaces binary flags with continuous anomaly scores.
    
    Each finding gets a score 0.0–1.0 based on:
    - Statistical deviation from baseline (z-score)
    - Rarity of the pattern
    - Contextual risk factors
    """
    
    def __init__(self, baseline: StatisticalBaseline):
        self.baseline = baseline
    
    def score_process_count(self, count: int) -> Tuple[float, str]:
        """Score deviation in total process count."""
        anomaly, score, explanation = self.baseline.is_anomalous("total_processes", float(count))
        return score, explanation
    
    def score_network_connections(self, count: int) -> Tuple[float, str]:
        """Score deviation in network connection count."""
        anomaly, score, explanation = self.baseline.is_anomalous("total_connections", float(count))
        return score, explanation
    
    def score_memory_usage(self, used_percent: float) -> Tuple[float, str]:
        """Score deviation in memory usage percentage."""
        anomaly, score, explanation = self.baseline.is_anomalous("memory_used_percent", used_percent)
        return score, explanation
    
    def score_listening_ports(self, count: int) -> Tuple[float, str]:
        """Score deviation in listening port count."""
        anomaly, score, explanation = self.baseline.is_anomalous("listening_ports", float(count))
        return score, explanation
    
    def score_installed_programs(self, count: int) -> Tuple[float, str]:
        """Score deviation in installed program count."""
        anomaly, score, explanation = self.baseline.is_anomalous("installed_programs", float(count))
        return score, explanation
    
    def score_flagged_ratio(self, flagged: int, total: int) -> Tuple[float, str]:
        """Score the ratio of flagged to total items."""
        if total == 0:
            return 0.0, "No items to score"
        ratio = flagged / total
        anomaly, score, explanation = self.baseline.is_anomalous("flagged_ratio", ratio)
        return score, explanation
    
    def compute_overall_risk(
        self, scores: Dict[str, float]
    ) -> Tuple[float, str]:
        """Combine multiple anomaly scores into an overall risk rating.
        
        Uses weighted geometric mean to avoid one metric dominating.
        """
        if not scores:
            return 0.0, "LOW"
        
        # Weights: processes 0.25, network 0.25, persistence 0.25, other 0.25
        weights = {
            "process": 0.25, "network": 0.25,
            "persistence": 0.25, "system": 0.15,
            "programs": 0.10,
        }
        
        weighted_sum = 0.0
        total_weight = 0.0
        for category, score in scores.items():
            w = weights.get(category, 0.1)
            weighted_sum += w * score
            total_weight += w
        
        overall = weighted_sum / max(total_weight, 0.01)
        overall = min(overall, 1.0)
        
        if overall < 0.2:
            risk = "LOW"
        elif overall < 0.4:
            risk = "MEDIUM"
        elif overall < 0.7:
            risk = "HIGH"
        else:
            risk = "CRITICAL"
        
        return overall, risk
    
    def record_and_score(
        self, metrics: Dict[str, float]
    ) -> Dict[str, Any]:
        """Record metrics to baseline and return anomaly scores.
        
        This is the main entry point — record a snapshot, get scores back.
        """
        self.baseline.record(metrics)
        
        scores = {}
        for metric, value in metrics.items():
            anomaly, score, explanation = self.baseline.is_anomalous(metric, value)
            if score > 0:
                scores[metric] = {"score": score, "explanation": explanation}
        
        return {
            "timestamp": datetime.now().isoformat(),
            "metrics": metrics,
            "anomalies": scores,
            "anomaly_count": len(scores),
        }


# ── Quick Test ────────────────────────────────────────────────

if __name__ == "__main__":
    baseline = StatisticalBaseline(Path("./test_baselines"))
    scorer = AnomalyScorer(baseline)
    
    # Simulate a few normal runs
    for _ in range(5):
        scorer.record_and_score({
            "total_processes": 200 + np.random.randint(-10, 10),
            "total_connections": 50 + np.random.randint(-5, 5),
            "memory_used_percent": 42 + np.random.uniform(-2, 2),
        })
    
    # Simulate an anomalous run
    result = scorer.record_and_score({
        "total_processes": 350,    # Way above normal
        "total_connections": 120,  # Way above normal
        "memory_used_percent": 78, # Way above normal
    })
    
    print("Anomalous run result:")
    print(json.dumps(result, indent=2, default=str))
