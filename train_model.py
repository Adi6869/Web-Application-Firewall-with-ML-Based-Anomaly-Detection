import os
import json
import numpy as np
import pandas as pd
import pickle
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix

from feature_extraction import extract_features, FEATURE_COLS

DATA_DIR = os.path.join(os.path.dirname(__file__), 'Training Data')
GOOD_CSV = os.path.join(DATA_DIR, 'Good_requests.csv')
ALL_CSV  = os.path.join(DATA_DIR, 'All_data.csv')

MODEL_DIR = os.path.join(os.path.dirname(__file__), 'Trained Model')
MODEL_FILE  = os.path.join(MODEL_DIR, 'isolation_forest_model.pkl')
SCALER_FILE = os.path.join(MODEL_DIR, 'scaler.pkl')

CONTAMINATION = 0.05
N_ESTIMATORS  = 200
RANDOM_STATE  = 42

BUILTIN_GOOD_SAMPLES = [
    # Login / Authentication (common patterns across all websites)
    ('POST', '/login',
     json.dumps({'email': 'user@example.com', 'password': 'Pass@1234!'})),
    ('POST', '/login',
     json.dumps({'username': 'alice', 'password': 'Alice@123$'})),
    ('POST', '/api/login',
     json.dumps({'email': 'bob@gmail.com', 'password': 'Bob#Secure99'})),
    ('POST', '/api/auth/login',
     json.dumps({'email': 'charlie@company.org', 'password': 'Ch@rlie!2024'})),
    ('POST', '/auth/signin',
     json.dumps({'email': 'admin@site.com', 'password': 'Admin@Pass1'})),

    # Signup / Registration
    ('POST', '/register',
     json.dumps({'name': 'Alice Smith', 'email': 'alice@example.com',
                 'phone': '9876543210', 'password': 'Alice@123$'})),
    ('POST', '/signup',
     json.dumps({'name': 'Bob Jones', 'email': 'bob@example.com',
                 'password': 'Bob@Secure1!'})),
    ('POST', '/api/register',
     json.dumps({'name': 'Test User', 'email': 'test@test.com',
                 'password': 'Test@1234$'})),
    ('POST', '/api/auth/signup',
     json.dumps({'name': 'John Doe', 'email': 'john@example.com',
                 'password': 'John#2024!'})),

    # Password Reset / Forgot Password
    ('POST', '/forgot-password',
     json.dumps({'email': 'user@example.com'})),
    ('POST', '/api/reset-password',
     json.dumps({'email': 'user@example.com', 'token': 'abc123',
                 'password': 'NewPass@123$'})),
    ('POST', '/api/verify-otp',
     json.dumps({'email': 'alice@test.com', 'otp': '654321'})),

    # Profile / Account Management
    ('GET',  '/profile', ''),
    ('GET',  '/account', ''),
    ('GET',  '/api/users/me', ''),
    ('PUT',  '/api/users/2',
     json.dumps({'name': 'Alice Smith', 'email': 'alice@example.com'})),
    ('PUT',  '/settings',
     json.dumps({'theme': 'dark', 'language': 'en'})),

    # Common Page Navigation
    ('GET',  '/', ''),
    ('GET',  '/home', ''),
    ('GET',  '/about', ''),
    ('GET',  '/contact', ''),
    ('GET',  '/login', ''),
    ('GET',  '/register', ''),
    ('GET',  '/dashboard', ''),
    ('GET',  '/products', ''),
    ('GET',  '/products/123', ''),
    ('GET',  '/blog', ''),
    ('GET',  '/faq', ''),
    ('GET',  '/health', ''),

    # Search / Filtering
    ('GET',  '/search?q=blue+shoes', ''),
    ('GET',  '/api/products?category=electronics&page=1', ''),
    ('POST', '/api/search',
     json.dumps({'query': 'blue widget', 'page': 1})),

    # Forms / User Content
    ('POST', '/contact',
     json.dumps({'name': 'Jane', 'email': 'jane@test.com',
                 'message': 'I have a question about your product.'})),
    ('POST', '/api/comments',
     json.dumps({'text': 'Great product!', 'rating': 5})),
    ('POST', '/api/comments',
     json.dumps({'text': 'Nice item, fast shipping.', 'rating': 4})),
    ('POST', '/api/posts',
     json.dumps({'title': 'Hello World', 'content': 'This is a test post.'})),

    # API / Data Endpoints
    ('GET',  '/api/data', ''),
    ('GET',  '/api/items?limit=20&offset=0', ''),
    ('POST', '/api/orders',
     json.dumps({'item_id': 42, 'quantity': 2})),
    ('DELETE', '/api/cart/5', ''),

    # Static Assets / Resources
    ('GET',  '/static/css/style.css', ''),
    ('GET',  '/images/logo.png', ''),
    ('GET',  '/favicon.ico', ''),
]


def _build_sample_row(method: str, path: str, body: str) -> dict:
    feats = extract_features(path, body)
    row = {'method': method, 'path': path, 'body': body, 'class': 'good'}
    for col, val in zip(FEATURE_COLS, feats):
        row[col] = val
    return row


def augment_good_csv(df: pd.DataFrame) -> pd.DataFrame:
    existing_keys = set(zip(df['method'], df['path']))
    new_rows = []
    for method, path, body in BUILTIN_GOOD_SAMPLES:
        if (method, path) not in existing_keys:
            new_rows.append(_build_sample_row(method, path, body))
            existing_keys.add((method, path))

    if not new_rows:
        print('[*] Built-in good samples already present — no augmentation needed.')
        return df

    new_df = pd.DataFrame(new_rows)
    for col in df.columns:
        if col not in new_df.columns:
            new_df[col] = None

    combined = pd.concat([df, new_df[df.columns]], ignore_index=True)
    combined.to_csv(GOOD_CSV, index=False)
    print(f'[*] Augmented training data: added {len(new_rows)} built-in good samples '
          f'-> total {len(combined)} rows')
    return combined


def load_and_prepare(csv_path: str) -> pd.DataFrame:
    df = pd.read_csv(csv_path)
    features = df.apply(lambda r: extract_features(r['path'], r['body']), axis=1)
    feat_df  = pd.DataFrame(features.tolist(), columns=FEATURE_COLS)
    for col in FEATURE_COLS:
        df[col] = feat_df[col].values
    return df


def main():
    # ── Step 1: Load and augment good-traffic dataset ─────────────────────────
    print('[*] Loading good-traffic dataset...')
    good_df = pd.read_csv(GOOD_CSV)
    good_df = augment_good_csv(good_df)

    # Re-extract features after augmentation
    good_df = load_and_prepare(GOOD_CSV)
    X_train = good_df[FEATURE_COLS].values.astype(float)
    print(f'    -> {X_train.shape[0]} normal samples, {X_train.shape[1]} features')

    # ── Step 2: Scale and train ───────────────────────────────────────────────
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)

    print('[*] Training Isolation Forest...')
    model = IsolationForest(
        n_estimators=N_ESTIMATORS,
        contamination=CONTAMINATION,
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    model.fit(X_train_scaled)
    print('    -> Training complete.')

    with open(MODEL_FILE, 'wb') as f:
        pickle.dump(model, f)
    with open(SCALER_FILE, 'wb') as f:
        pickle.dump(scaler, f)
    print(f'[*] Model saved  -> {MODEL_FILE}')
    print(f'[*] Scaler saved -> {SCALER_FILE}')

    # ── Step 3: Evaluate on combined dataset (if available) ───────────────────
    if os.path.exists(ALL_CSV):
        print('\n[*] Evaluating on combined dataset (All_data.csv)...')
        all_df = load_and_prepare(ALL_CSV)
        X_all  = all_df[FEATURE_COLS].values.astype(float)
        X_all_scaled = scaler.transform(X_all)

        preds = model.predict(X_all_scaled)

        true_labels = all_df['class'].apply(
            lambda c: 1 if str(c).strip().lower() in ('good', '0') else -1
        ).values

        target_names = ['Anomaly (-1)', 'Normal  (+1)']
        print(classification_report(true_labels, preds, target_names=target_names))
        print('Confusion matrix:')
        print(confusion_matrix(true_labels, preds))

        acc = (preds == true_labels).mean()
        print(f'\nOverall accuracy: {acc:.4f}')
    else:
        print('[!] All_data.csv not found - skipping evaluation.')


if __name__ == '__main__':
    main()
