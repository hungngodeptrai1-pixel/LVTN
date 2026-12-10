"""
detector.py - Nạp các mô hình do train_iforest.py tạo ra và chấm điểm bất thường cho soar_app.py.

Mỗi cổng có mô hình riêng, học KHÔNG giám sát từ lưu lượng bình thường của chính cổng đó (xem features.py):
Isolation Forest + khoảng cách phía tăng so với mức bình thường. Không có sàn băng thông hay hệ số cố định nào.

Hợp đồng với soar_app.py:
    WINDOW              số mẫu liên tiếp soar_app.py gom lại (đọc từ iforest_meta.json)
    THRESHOLD           ngưỡng điểm chung (điểm đã chuẩn hoá theo ngưỡng tự học của từng cổng)
    PER_PORT = True     mỗi interface có mô hình và ngưỡng TỰ HỌC riêng
    has_model(key)      key = "Thiet_bi/Interface", vd "SW3/Ethernet1/2"
    threshold_for(key)  ngưỡng của cổng đó
    score(window, key)  float 0..1, càng cao càng bất thường
                        window: WINDOW dòng [in_kbps, out_kbps, in_pps, out_pps], dòng mới nhất ở cuối

Cần cùng thư mục: features.py, iforest_models.joblib, iforest_meta.json (chạy train_iforest.py để tạo).
Thiếu file hoặc thiếu thư viện thì import file này báo lỗi rõ ràng và soar_app.py tự tắt AI,
phần đo băng thông vẫn chạy bình thường.
"""
import json
import os
import threading

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
META_PATH = os.path.join(HERE, "iforest_meta.json")
MODEL_PATH = os.path.join(HERE, "iforest_models.joblib")

if not (os.path.exists(META_PATH) and os.path.exists(MODEL_PATH)):
    raise FileNotFoundError("Chua co iforest_models.joblib / iforest_meta.json cung thu muc voi detector.py. "
                            "Hay chay train_iforest.py truoc.")

try:
    import joblib
except ImportError as e:
    raise RuntimeError("Chua cai joblib/scikit-learn (pip install scikit-learn joblib)") from e

from features import ROW_FEATURES, row_features, up_distance, combine

with open(META_PATH, encoding="utf-8") as f:
    _META = json.load(f)

if _META.get("scoring") != "if+updist-v2" or _META.get("features") != ROW_FEATURES:
    raise RuntimeError("Mo hinh cu (khac cach cham diem hien tai). Hay chay lai train_iforest.py")

WINDOW = int(_META["window"])
THRESHOLD = float(_META["threshold"])
PER_PORT = True
_PORTS = {k: {"thr": float(v["threshold"]), "thr_if": float(v["thr_if"]), "thr_dist": float(v["thr_dist"]),
              "med": np.asarray(v["med"], dtype=np.float64), "scale": np.asarray(v["scale"], dtype=np.float64)}
          for k, v in _META["ports"].items()}
_MODELS = joblib.load(MODEL_PATH)

if set(_MODELS) != set(_PORTS):
    raise RuntimeError("iforest_models.joblib va iforest_meta.json khong cung mot lan huan luyen")

_LOCK = threading.Lock()        # soar_app.py goi tu nhieu thread


def has_model(key):
    return key in _MODELS


def threshold_for(key):
    p = _PORTS.get(key)
    return p["thr"] if p else THRESHOLD


def score(window, key):
    if key not in _MODELS:
        raise KeyError("Khong co mo hinh cho cong %s" % key)
    x = np.nan_to_num(np.asarray(window, dtype=np.float64))
    if x.shape != (WINDOW, 4):
        raise ValueError("window phai co dang (%d, 4), nhan duoc %s" % (WINDOW, x.shape))
    p = _PORTS[key]
    F = row_features(x[-1:])                      # chi dung giay moi nhat
    d, gate = up_distance(F, p["med"], p["scale"])
    with _LOCK:
        s_if = -_MODELS[key].score_samples(F)
    return float(combine(s_if, d, gate, p["thr_if"], p["thr_dist"])[0])


def info():
    return dict(_META)
