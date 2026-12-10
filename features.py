import numpy as np

ROW_FEATURES = ["in_kbps", "out_kbps", "in_pps", "out_pps"]
OUT_THRESHOLD = 0.8       
SCALE_FLOOR = 0.1          


def row_features(X):
    return np.log1p(np.clip(np.nan_to_num(np.asarray(X, dtype=np.float64)), 0, None))


def fit_scale(F):
    med = np.median(F, axis=0)
    mad = np.median(np.abs(F - med), axis=0) * 1.4826
    return med, np.maximum(mad, SCALE_FLOOR)


def up_distance(F, med, scale):
    Z = (F - med) / scale
    d = np.sqrt((np.clip(Z, 0, None) ** 2).sum(axis=1))
    return d, Z.max(axis=1) > 0


def combine(s_if, d, gate, thr_if, thr_dist):
    c = np.maximum(np.where(gate, s_if / thr_if, 0.0), d / thr_dist)
    return np.minimum(1.0, c * OUT_THRESHOLD)
