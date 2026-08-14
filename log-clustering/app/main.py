import os
import re
import sys
import torch
import joblib
import logging
import argparse
import numpy as np
import pandas as pd
from collections import Counter
from urllib.parse import urlparse, unquote
from sklearn.preprocessing import MinMaxScaler
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import silhouette_score
from sklearn.model_selection import train_test_split
from sklearn.cluster import KMeans
from app.decoder import parse_dec_file_to_dataframe

# ============================================================
# Logging
# ============================================================
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("clustering.log", encoding="utf-8")
    ]
)
logger = logging.getLogger(__name__)

SEED = 42

STRUCTURAL_WEIGHT = 5.0

def set_seed(seed=SEED):
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
logger.info(f"Using device: {device}")


# ============================================================
# Autoencoder
# ============================================================
class Autoencoder(torch.nn.Module):
    def __init__(self, input_dim, latent_dim=32, dropout_rate=0.2):
        super().__init__()
        mid_dim = max(128, min(512, input_dim // 4))

        self.encoder = torch.nn.Sequential(
            torch.nn.Linear(input_dim, mid_dim),
            torch.nn.BatchNorm1d(mid_dim),
            torch.nn.ReLU(),
            torch.nn.Dropout(dropout_rate),
            torch.nn.Linear(mid_dim, 128),
            torch.nn.BatchNorm1d(128),
            torch.nn.ReLU(),
            torch.nn.Dropout(dropout_rate),
            torch.nn.Linear(128, latent_dim),
            torch.nn.BatchNorm1d(latent_dim),
            torch.nn.ReLU(),
        )
        self.decoder = torch.nn.Sequential(
            torch.nn.Linear(latent_dim, 128),
            torch.nn.BatchNorm1d(128),
            torch.nn.ReLU(),
            torch.nn.Dropout(dropout_rate),
            torch.nn.Linear(128, mid_dim),
            torch.nn.BatchNorm1d(mid_dim),
            torch.nn.ReLU(),
            torch.nn.Dropout(dropout_rate),
            torch.nn.Linear(mid_dim, input_dim),
            torch.nn.Sigmoid(),
        )

    def forward(self, x):
        z = self.encoder(x)
        return self.decoder(z), z


# ============================================================
# Shannon Entropy
# ============================================================
def _shannon_entropy(s: str) -> float:
    """
    Measure randomness of a string.
    High entropy → likely random/encoded payload (suspicious).
    Low entropy  → likely human-readable path (normal).
    Computed separately for full URL, path, and query
    so the model gets fine-grained signal per URL component.
    """
    if not s:
        return 0.0
    counts = Counter(s)
    total  = len(s)
    return -sum((c / total) * np.log2(c / total) for c in counts.values())


HTTP_METHOD_GROUPS = {
    'GET':  (1, 0),
    'HEAD': (1, 0),
    'POST':   (0, 1),
    'PUT':    (0, 1),
    'PATCH':  (0, 1),
    'DELETE': (0, 1),
}

def extract_structural_features(url: str, method: str = '', status: int = 0) -> list:
    """
    13 structural features.

    URL (9):
      0  len(url)
      1  len(query)
      2  len(query_params)
      3  n_suspicious_chars
      4  path traversal (..)
      5  has_extension
      6  entropy(url)
      7  entropy(path)
      8  entropy(query)

    Method (2):  2-bit encoding instead of 9-way one-hot
      9  method_is_get      (GET, HEAD)
      10 method_is_mutating (POST, PUT, PATCH, DELETE)
      "other" (OPTIONS, TRACE, CONNECT) → both 0

    Status (1):  group bucket only
      11 status_group  (0.1=1xx … 0.5=5xx)
    """
    try:
        parsed        = urlparse(unquote(unquote(url)))
        path          = parsed.path
        query         = parsed.query
        suspicious    = set("<>'\";(){}[]|\\`~!@#$%^&*")
        n_suspicious  = sum(1 for c in url if c in suspicious)
        path_segments = [s for s in path.split('/') if s]
        query_params  = [p for p in query.split('&') if p] if query else []
        has_extension = int('.' in (path_segments[-1] if path_segments else ''))

        url_feats = [
            len(url),
            len(query),
            len(query_params),
            n_suspicious,
            int('..' in path),
            has_extension,
            _shannon_entropy(url),
            _shannon_entropy(path),
            _shannon_entropy(query),
        ]
    except Exception as e:
        logger.warning(f"Failed to extract URL features for '{url}': {e}")
        url_feats = [0.0] * 9

    method_upper          = (method or '').strip().upper()
    is_get, is_mutating   = HTTP_METHOD_GROUPS.get(method_upper, (0, 0))

    try:
        status_int   = int(status)
        status_group = (status_int // 100) / 10.0 if status_int >= 100 else 0.0
    except (ValueError, TypeError):
        status_group = 0.0

    return url_feats + [is_get, is_mutating, status_group]

# ============================================================
# Request key helpers
# ============================================================
def _mask(url: str) -> str:
    """Replace all digit sequences with <NUM> to normalize route patterns."""
    return re.sub(r'\d+', '<NUM>', url)


def _make_key(method: str, status, url: str) -> tuple:
    """
    Canonical 3-tuple key for deduplication and cluster lookup.
    (method_upper, status_str, masked_url)
    """
    return (
        (method or '').strip().upper(),
        str(status) if pd.notna(status) else '0',
        _mask(str(url)),
    )


def _tfidf_string(method: str, status, masked_url: str) -> str:
    """
    Build the string fed into TF-IDF char n-gram vectorizer.
    Prefixing method and status lets n-grams capture patterns
    like 'GET', 'POST', '404', '200' alongside path characters.

    Example: 'GET 404 /api/<NUM>/reset'
    """
    m = (method or 'UNK').strip().upper()
    s = str(status) if pd.notna(status) else '0'
    return f"{m} {s} {masked_url}"


# ============================================================
# Extract unique (method, status, url) triples
# ============================================================
def extract_unique_requests(df: pd.DataFrame) -> list:
    """
    Deduplicate log rows into unique (method, status, masked_url) triples.

    Returns a list of dicts:
      {
        'key':       (method, status_str, masked_url),
        'tfidf_str': enriched string for TF-IDF,
        'method':    str,
        'status':    str,
        'url':       masked_url str,
      }

    Missing 'method' or 'status' columns are tolerated with a warning
    so the pipeline stays backward-compatible with simpler log parsers.
    """
    if 'url' not in df.columns:
        raise ValueError("Column 'url' not found in dataframe.")

    if 'method' not in df.columns:
        logger.warning("Column 'method' not found — defaulting to 'GET'.")
        df = df.copy()
        df['method'] = 'GET'

    if 'status' not in df.columns:
        logger.warning("Column 'status' not found — defaulting to 200.")
        df = df.copy()
        df['status'] = 200

    seen = {}
    for _, row in df.iterrows():
        url = row['url']
        if pd.isna(url):
            continue
        key = _make_key(row['method'], row['status'], url)
        if key not in seen:
            seen[key] = {
                'key':       key,
                'tfidf_str': _tfidf_string(key[0], key[1], key[2]),
                'method':    key[0],
                'status':    key[1],
                'url':       key[2],
            }

    requests = list(seen.values())
    logger.info(f"Unique (method, status, url) triples after masking: {len(requests)}")
    return requests


# ============================================================
# Vectorization
# ============================================================
def vectorize_requests(requests: list, out_dir: str = "."):
    """
    Build combined feature matrix:

      [  TF-IDF (1000 dims)  |  Structural * STRUCTURAL_WEIGHT (12 dims)  ]

    TF-IDF input: enriched string "METHOD STATUS masked_url"
      → char_wb 3-5 gram captures method/status token patterns
        alongside URL character structure.

    Both blocks are MinMax-normalized to [0, 1] before combining.
    """
    tfidf_strings = [r['tfidf_str'] for r in requests]
    methods       = [r['method']    for r in requests]
    statuses      = [r['status']    for r in requests]
    urls          = [r['url']       for r in requests]

    # ── TF-IDF ────────────────────────────────────────────────
    logger.info("TF-IDF vectorization (char_wb, 3-5 gram) on enriched strings...")
    vectorizer = TfidfVectorizer(
        analyzer='char_wb',
        ngram_range=(3, 5),
        max_features=5000,
        sublinear_tf=True,
        min_df=2,
        max_df=0.95,
    )
    X_tfidf = vectorizer.fit_transform(tfidf_strings).toarray().astype(np.float32)
    logger.info(f"TF-IDF shape: {X_tfidf.shape}")

    logger.info("Extracting structural features (url + method + status)...")
    X_structural = np.array(
        [extract_structural_features(url, method, status)
         for url, method, status in zip(urls, methods, statuses)],
        dtype=np.float32
    )
    logger.info(f"Structural features shape: {X_structural.shape}")

    # ── Normalize each block to [0, 1] ────────────────────────
    tfidf_scaler  = MinMaxScaler()
    struct_scaler = MinMaxScaler()
    X_tfidf_s     = tfidf_scaler.fit_transform(X_tfidf)
    X_struct_s    = struct_scaler.fit_transform(X_structural)

    # ── Weight and combine ────────────────────────────────────
    X_combined = np.hstack(
        [X_tfidf_s, X_struct_s * STRUCTURAL_WEIGHT]
    ).astype(np.float32)
    logger.info(f"Combined feature shape: {X_combined.shape}")

    joblib.dump(vectorizer,    os.path.join(out_dir, "tfidf_vectorizer.pkl"))
    joblib.dump(tfidf_scaler,  os.path.join(out_dir, "tfidf_scaler.pkl"))
    joblib.dump(struct_scaler, os.path.join(out_dir, "struct_scaler.pkl"))
    logger.info("Vectorizer and scalers saved.")

    return X_combined, vectorizer


# ============================================================
# Autoencoder Training
# ============================================================
def train_autoencoder(
    X: np.ndarray,
    latent_dim: int = 32,
    epochs: int = 15,        
    batch_size: int = 64,    
    patience: int = 5,        
    out_dir: str = ".",
) -> np.ndarray:

    use_val_split = len(X) >= 10
    if use_val_split:
        X_train, X_val = train_test_split(X, test_size=0.15, random_state=SEED)
    else:
        X_train = X
        X_val   = None
        logger.warning("< 10 samples: early stopping disabled.")

    X_train_t = torch.tensor(X_train, dtype=torch.float32).to(device)
    X_full_t  = torch.tensor(X,       dtype=torch.float32).to(device)
    X_val_t   = torch.tensor(X_val,   dtype=torch.float32).to(device) if use_val_split else None

    model     = Autoencoder(X.shape[1], latent_dim).to(device)
    optimizer = torch.optim.Adam(model.parameters(), lr=1e-3, weight_decay=1e-5)
    scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(optimizer, mode='min', factor=0.5, patience=5)
    criterion = torch.nn.MSELoss()

    best_val_loss    = float('inf')
    best_state       = None
    patience_counter = 0

    logger.info(f"Training Autoencoder: {epochs} epochs, batch={batch_size}, latent_dim={latent_dim}")

    for epoch in range(epochs):
        model.train()
        perm       = torch.randperm(X_train_t.size(0))
        epoch_loss = 0.0
        n_batches  = 0

        for i in range(0, X_train_t.size(0), batch_size):
            batch = X_train_t[perm[i:i + batch_size]]
            optimizer.zero_grad()
            recon, _ = model(batch)
            loss     = criterion(recon, batch)
            loss.backward()
            optimizer.step()
            epoch_loss += loss.item()
            n_batches  += 1

        avg_train = epoch_loss / n_batches

        if use_val_split:
            model.eval()
            with torch.no_grad():
                val_recon, _ = model(X_val_t)
                avg_val      = criterion(val_recon, X_val_t).item()
            scheduler.step(avg_val)

            if (epoch + 1) % 10 == 0:
                logger.info(f"Epoch [{epoch+1:3d}/{epochs}] Train: {avg_train:.6f} | Val: {avg_val:.6f}")

            if avg_val < best_val_loss:
                best_val_loss    = avg_val
                best_state       = {k: v.clone() for k, v in model.state_dict().items()}
                patience_counter = 0
            else:
                patience_counter += 1
                if patience_counter >= patience:
                    logger.info(f"Early stopping at epoch {epoch + 1}")
                    break
        else:
            if (epoch + 1) % 10 == 0:
                logger.info(f"Epoch [{epoch+1:3d}/{epochs}] Train: {avg_train:.6f}")
            best_state = {k: v.clone() for k, v in model.state_dict().items()}

    model.load_state_dict(best_state)
    torch.save(
        {
            'model_state_dict': best_state,
            'input_dim':        X.shape[1],
            'latent_dim':       latent_dim,
        },
        os.path.join(out_dir, "autoencoder_model.pt")
    )
    logger.info("Autoencoder model saved.")

    model.eval()
    with torch.no_grad():
        _, embeddings = model(X_full_t)

    return embeddings.cpu().numpy()


# ============================================================
# Clustering
# ============================================================
def cluster_embeddings(embeddings: np.ndarray, n_clusters: int = 10):
    """
    Cluster 32-dim autoencoder embeddings with KMeans.

    Returns:
        labels    : cluster assignment per request
        clusterer : fitted KMeans object
        metrics   : dict with inertia and silhouette score
    """
    logger.info(f"Running KMeans clustering (k={n_clusters})...")
    clusterer = KMeans(n_clusters=n_clusters, random_state=SEED, n_init=10, max_iter=300)
    labels    = clusterer.fit_predict(embeddings)
    metrics   = {
        'n_clusters': n_clusters,
        'inertia':    float(clusterer.inertia_),
    }
    logger.info(f"KMeans done. Inertia: {clusterer.inertia_:.4f}")

    if len(set(labels)) > 1:
        sil = silhouette_score(embeddings, labels, metric='euclidean')
        metrics['silhouette_score'] = float(sil)
        logger.info(f"Silhouette Score: {sil:.4f}")
    else:
        metrics['silhouette_score'] = None
        logger.warning("Silhouette Score cannot be computed (too few clusters).")

    return labels, clusterer, metrics


# ============================================================
# Annotated Log Writer
# ============================================================
def write_annotated_log(
    in_file: str,
    df: pd.DataFrame,
    key_to_cluster: dict,
    out_log_path: str,
):
    """
    Re-write the original log file with a cluster number appended
    to each line.

    Lookup key is (method, status, masked_url) — the same 3-tuple
    used during training — so lines with identical URLs but different
    methods or status codes get their own correct cluster label.

    Example output line:
        54.36.149.41 - - [22/Jan/2019:03:56:14 +0330] "GET /api HTTP/1.1" 200 1234 3
    """
    written = 0
    skipped = 0

    with open(in_file, 'r', encoding='utf-8', errors='replace') as fin, \
         open(out_log_path, 'w', encoding='utf-8') as fout:

        for raw_line, (_, row) in zip(fin, df.iterrows()):
            raw_line = raw_line.rstrip('\n')
            url      = row.get('url', '')

            if pd.isna(url) or url == '':
                fout.write(raw_line + '\n')
                skipped += 1
                continue

            key     = _make_key(row.get('method', 'GET'), row.get('status', 0), url)
            cluster = key_to_cluster.get(key, -1)
            fout.write(f"{raw_line} {cluster}\n")
            written += 1

    logger.info(
        f"Annotated log saved to: {out_log_path} "
        f"({written} labeled lines, {skipped} lines without URL)"
    )


# ============================================================
# Main Pipeline
# ============================================================
def cluster_urls_from_log(
    df: pd.DataFrame,
    out_path: str,
    n_clusters: int = 10,
    in_file: str = None,
):
    """
    Full pipeline:
      1. Extract unique (method, status, url) triples
      2. Vectorize → TF-IDF (1000 dims) + structural features (28 dims)
      3. Train Autoencoder → compress to 32-dim latent embeddings
      4. Normalize embeddings to [0, 1]
      5. KMeans clustering on embeddings
      6. Save CSV, TXT summary, and annotated log

    Changes from original:
      - TF-IDF max_features: 5000 → 1000 (5× smaller input matrix)
      - TF-IDF min_df: 1 → 2, added max_df=0.95 (drop noise n-grams)
      - Autoencoder mid_dim capped at 512 (was unbounded, reached 1257)
      - Training epochs: 50 → 20
      - Batch size: 64 → 256 (fewer steps per epoch on CPU)
      - Early stopping patience: 5 → 3
    """
    out_dir = os.path.dirname(out_path) or "."

    # ── Step 1: Extract unique requests ───────────────────────
    requests = extract_unique_requests(df)
    if len(requests) < 2:
        logger.error("Too few unique requests (minimum 2).")
        sys.exit(1)

    # ── Step 2: Vectorize (TF-IDF + Structural) ───────────────
    X, vectorizer = vectorize_requests(requests, out_dir)

    # ── Step 3: Train Autoencoder → 32-dim embeddings ─────────
    # CHANGE: epochs=20, batch_size=256, patience=3
    embeddings = train_autoencoder(
        X,
        latent_dim=32,
        epochs=20,
        batch_size=64,
        patience=5,
        out_dir=out_dir,
    )


    final_scaler = MinMaxScaler()
    embeddings   = final_scaler.fit_transform(embeddings).astype(np.float32)
    joblib.dump(final_scaler, os.path.join(out_dir, "embedding_scaler.pkl"))
    logger.info(f"Embeddings normalized. Shape: {embeddings.shape}")

    # ── Step 5: KMeans Clustering ─────────────────────────────
    labels, clusterer, metrics = cluster_embeddings(embeddings, n_clusters=n_clusters)
    joblib.dump(clusterer, os.path.join(out_dir, "kmeans_model.pkl"))

    # ── Step 6: Save outputs ──────────────────────────────────
    clustered      = {lbl: [] for lbl in range(n_clusters)}
    key_to_cluster = {}
    for req, lbl in zip(requests, labels):
        clustered[lbl].append(req)
        key_to_cluster[req['key']] = int(lbl)

    txt_path = f"{out_path}.txt"
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(f"Clustering Method : KMeans\n")
        f.write(f"Total Requests    : {len(requests)}\n")
        f.write(f"Clusters          : {n_clusters}\n")
        if metrics.get('silhouette_score') is not None:
            f.write(f"Silhouette Score  : {metrics['silhouette_score']:.4f}\n")
        f.write("=" * 50 + "\n")
        for lbl, reqs in clustered.items():
            if not reqs:
                continue
            f.write(f"\nCluster {lbl} ({len(reqs)} requests):\n")
            for r in reqs:
                f.write(f"  [{r['method']} {r['status']}] {r['url']}\n")

    df_out = pd.DataFrame([
        {
            'method':     r['method'],
            'status':     r['status'],
            'masked_url': r['url'],
            'cluster':    lbl,
        }
        for r, lbl in zip(requests, labels)
    ]).sort_values(by='cluster')
    df_out.to_csv(out_path, index=False, encoding="utf-8")

    pd.DataFrame([metrics]).to_csv(
        os.path.join(out_dir, "clustering_summary.csv"), index=False
    )

    # ── Step 7: Write annotated log ───────────────────────────
    if in_file:
        log_out_path = os.path.join(out_dir, "clustered_output.log")
        write_annotated_log(in_file, df, key_to_cluster, log_out_path)

    logger.info(f"Done. Output saved to: {out_path}")
    return df_out, metrics


# ============================================================
# Entry Point
# ============================================================
if __name__ == "__main__":
    set_seed(SEED)

    parser = argparse.ArgumentParser(description="Cluster NGINX log requests using Autoencoder + KMeans")
    parser.add_argument("in_file",  help="Path to NGINX log file")
    parser.add_argument("out_file", help="Path to output CSV")
    parser.add_argument("-n", type=int, default=10, help="Number of KMeans clusters (default: 10)")
    args = parser.parse_args()

    if not os.path.exists(args.in_file):
        logger.error(f"File not found: '{args.in_file}'")
        sys.exit(1)

    out_dir = os.path.dirname(args.out_file)
    if out_dir and not os.path.exists(out_dir):
        logger.error(f"Output directory not found: '{out_dir}'")
        sys.exit(1)

    df = parse_dec_file_to_dataframe(args.in_file)
    logger.info(f"Loaded {len(df)} rows from {args.in_file}")

    cluster_urls_from_log(
        df,
        args.out_file,
        n_clusters=args.n,
        in_file=args.in_file,
    )