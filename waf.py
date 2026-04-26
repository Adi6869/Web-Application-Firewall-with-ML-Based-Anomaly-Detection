import os
import json
import datetime
import pickle
import numpy as np
from dataclasses import dataclass

from feature_extraction import extract_features

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ANOMALY_THRESHOLD = -0.05


class MLDetector:
    def __init__(
        self,
        model_path: str = os.path.join(BASE_DIR, 'Trained Model', 'isolation_forest_model.pkl'),
        scaler_path: str = os.path.join(BASE_DIR, 'Trained Model', 'scaler.pkl'),
        threshold: float = ANOMALY_THRESHOLD,
    ):
        with open(model_path, 'rb') as f:
            self._model = pickle.load(f)
        with open(scaler_path, 'rb') as f:
            self._scaler = pickle.load(f)
        self._threshold = threshold

        print(f'[OK] Isolation Forest model loaded from {model_path}')
        print(f'[OK] Scaler loaded from {scaler_path}')
        print(f'[OK] Anomaly threshold: score < {self._threshold}')

    def analyse(self, path: str, body: str) -> tuple:
        features = extract_features(path, body)
        X = np.array(features, dtype=float).reshape(1, -1)
        X_scaled = self._scaler.transform(X)
        score = self._model.decision_function(X_scaled)[0]
        # -1 = anomaly (block), +1 = normal (allow)
        prediction = -1 if score < self._threshold else 1
        return int(prediction), float(score)


BYPASS_PATHS = [
    '/static/',                     # Static assets — no attack surface
    '/images/',                     # Image files
    '/favicon.ico',                 # Favicon
    '/identity/api/auth/verify',    # JWT token verification — long base64 body trips the model
]


@dataclass
class WAFResult:
    action: str
    prediction: int
    score: float


class WAFEngine:
    def __init__(self, detector, log_dir: str = os.path.join(BASE_DIR, 'logs')):
        self._detector = detector
        self._log_dir = log_dir
        os.makedirs(self._log_dir, exist_ok=True)

    def _is_bypassed(self, path: str) -> bool:
        """Return True if this path should skip ML inspection."""
        clean = path.split('?')[0]  # strip query string for prefix matching
        return any(clean.startswith(prefix) for prefix in BYPASS_PATHS)

    def inspect(self, path: str, body: str) -> WAFResult:
        if self._is_bypassed(path):
            self._log(path, body, 1, 0.0, 'BYPASS')
            return WAFResult(action='ALLOW', prediction=1, score=0.0)

        prediction, score = self._detector.analyse(path, body)
        action = 'BLOCK' if prediction == -1 else 'ALLOW'

        self._log(path, body, prediction, score, action)

        return WAFResult(action=action, prediction=prediction, score=score)

    def _log(self, path: str, body: str, prediction: int, score: float, action: str):
        today = datetime.date.today().isoformat()
        log_file = os.path.join(self._log_dir, f'waf_{today}.log')
        record = {
            'timestamp':  datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'path':       path,
            'body':       body[:500],
            'prediction': prediction,
            'score':      round(score, 6),
            'action':     action,
        }
        with open(log_file, 'a', encoding='utf-8') as fh:
            fh.write(json.dumps(record) + '\n')
