
# SYMPACT - ML training pipeline
#
# Generates synthetic keystroke timing data for initial model development.
# Real-world evaluation requires actual typing data; synthetic results must
# not be presented as real-world performance.

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from analyzer.ml.features import FEATURE_ORDER
from analyzer.ml.model import AnomalyDetector


def generate_synthetic_normal(n_samples: int = 5000,
                              seed: int = 42) -> np.ndarray:
    rng = np.random.RandomState(seed)
    samples = np.zeros((n_samples, len(FEATURE_ORDER)))

    for i in range(n_samples):
        mean_iv = rng.uniform(80, 250)
        std_iv = rng.uniform(30, 100)
        min_iv = max(15, mean_iv - 3 * std_iv + rng.uniform(0, 20))
        max_iv = mean_iv + 3 * std_iv + rng.uniform(0, 100)
        p95 = mean_iv + 1.645 * std_iv + rng.uniform(-10, 10)
        kps = 1000.0 / mean_iv if mean_iv > 0 else 0
        cv = std_iv / mean_iv if mean_iv > 0 else 0
        short_ratio = rng.uniform(0.01, 0.08)
        burst_freq = rng.uniform(0, 2)
        consistency = max(0.0, 1.0 - cv)

        samples[i] = [
            mean_iv, std_iv, min_iv, max_iv, p95,
            kps, cv, short_ratio, burst_freq, consistency,
        ]
    return samples


def generate_synthetic_attack(n_samples: int = 500,
                              seed: int = 42) -> np.ndarray:
    rng = np.random.RandomState(seed)
    samples = np.zeros((n_samples, len(FEATURE_ORDER)))

    for i in range(n_samples):
        mean_iv = rng.uniform(1, 15)
        std_iv = rng.uniform(0.1, 3)
        min_iv = max(0.1, mean_iv - std_iv)
        max_iv = mean_iv + std_iv + rng.uniform(0, 5)
        p95 = mean_iv + 1.645 * std_iv
        kps = 1000.0 / mean_iv if mean_iv > 0 else 900
        cv = std_iv / mean_iv if mean_iv > 0 else 0
        short_ratio = rng.uniform(0.8, 1.0)
        burst_freq = rng.uniform(10, 50)
        consistency = max(0.0, 1.0 - cv)

        samples[i] = [
            mean_iv, std_iv, min_iv, max_iv, p95,
            kps, cv, short_ratio, burst_freq, consistency,
        ]
    return samples


def evaluate_model(detector: AnomalyDetector, normal: np.ndarray,
                   attack: np.ndarray) -> dict:
    from analyzer.ml.features import FEATURE_ORDER

    def _predict_batch(data: np.ndarray) -> list[bool]:
        results = []
        for row in data:
            features = {f: float(row[j]) for j, f in enumerate(FEATURE_ORDER)}
            pred = detector.predict(features)
            results.append(pred["anomaly_detected"])
        return results

    normal_preds = _predict_batch(normal)
    attack_preds = _predict_batch(attack)

    tp = sum(attack_preds)
    fn = len(attack_preds) - tp
    fp = sum(normal_preds)
    tn = len(normal_preds) - fp

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)
           if (precision + recall) > 0 else 0.0)
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "normal_samples": len(normal_preds),
        "attack_samples": len(attack_preds),
        "note": "Evaluated on SYNTHETIC data only. Real-world performance "
                "will differ.",
    }


def train_model(output_dir: Path) -> dict:
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    normal = generate_synthetic_normal()
    attack = generate_synthetic_attack()

    detector = AnomalyDetector()
    model_path = output_dir / "anomaly_model.joblib"
    detector.train(normal, save_path=model_path)

    evaluation = evaluate_model(detector, normal, attack)

    report = {
        "model_path": str(model_path),
        "model_info": detector.model_info(),
        "evaluation": evaluation,
    }
    report_path = output_dir / "training_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    import sys

    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("models")
    result = train_model(out)
    print("SYMPACT ML Model Training")
    print("=========================")
    print(f"Model saved: {result['model_path']}")
    info = result["model_info"]
    print(f"Version: {info['version']}")
    print(f"Training samples: {info['sample_count']}")
    print(f"Features: {info['feature_count']}")
    print()
    ev = result["evaluation"]
    print("Evaluation (synthetic data):")
    print(f"  Precision:          {ev['precision']}")
    print(f"  Recall:             {ev['recall']}")
    print(f"  F1 Score:           {ev['f1_score']}")
    print(f"  False Positive Rate: {ev['false_positive_rate']}")
    print(f"  TP={ev['true_positives']}  FP={ev['false_positives']}  "
          f"TN={ev['true_negatives']}  FN={ev['false_negatives']}")
    print()
    print("WARNING: These results are from synthetic data only.")
