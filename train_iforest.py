#!/usr/bin/env python3
"""
train_iforest.py - Huấn luyện Isolation Forest (học KHÔNG giám sát) từ dataset.csv do soar_app.py thu được.

Cách chạy:
    pip install scikit-learn numpy joblib
    python3 train_iforest.py
    python3 train_iforest.py --target-fpr 0.01
    python3 train_iforest.py --only "SW3/Ethernet1/2,Target_Server/Red Hat, Inc. Device 0001"

Đầu ra (cùng thư mục), detector.py tự đọc:
    iforest_models.joblib   mỗi interface một mô hình Isolation Forest
    iforest_meta.json       window, ngưỡng TỰ HỌC của từng cổng, kết quả đánh giá

Ý tưởng (đúng yêu cầu "mô hình tự học giám sát, tự phát hiện bất thường, không set ngưỡng cố định"):
  1. Mỗi interface là một chuỗi thời gian 1 mẫu/giây. Mỗi cổng có băng thông "bình thường" rất khác nhau
     (cổng access vs Port-channel vs server) nên MỖI CỔNG MỘT MÔ HÌNH, tự học mức bình thường của chính nó.
  2. Isolation Forest CHỈ HỌC từ các cửa sổ hoàn toàn bình thường (không dòng nào Label=1). Không cần mẫu tấn công
     để huấn luyện. Nhãn Label chỉ dùng để ĐÁNH GIÁ trên tập test.
  3. KHÔNG trích đặc trưng theo cửa sổ: mỗi GIÂY là một mẫu gồm 4 số đo thô (băng thông vào/ra, gói/giây vào/ra,
     lấy log1p cho đỡ lệch). Mô hình học từ TOÀN BỘ các giây bình thường. Cửa sổ (--window) chỉ dùng để chia khối dữ liệu.
  4. Mỗi cổng có hai thành phần học không giám sát (xem features.py): Isolation Forest và khoảng cách phía tăng so với
     mức bình thường (trung vị/MAD). Thành phần thứ hai thay cho luật "vượt k lần đỉnh" cũ vì Isolation Forest không
     ngoại suy. Không còn sàn băng thông hay hệ số cố định nào do người đặt.
     Điểm cuối 0..1, đã chuẩn hoá để NGƯỠNG CHUNG là 0.8; ngưỡng riêng của từng thành phần (thr_if, thr_dist) tự học:
     lấy phân vị (1 - target_fpr/2) của điểm trên dữ liệu bình thường chưa từng thấy của chính cổng đó.
  5. Chia dữ liệu theo KHỐI liên tiếp (300 dòng), không chồng lấn giữa train/val/test.
     Khối có tấn công đều dành cho test. Báo cáo precision, recall, FPR, độ trễ phát hiện và so với luật ngưỡng cố định cũ.
"""
import argparse
import csv
import io
import json
import os
import sys
import time

import numpy as np

try:
    import joblib
    from sklearn.ensemble import IsolationForest
except ImportError:
    sys.exit("Chua cai thu vien. Chay: pip install scikit-learn numpy joblib")

from features import (ROW_FEATURES, OUT_THRESHOLD, row_features, fit_scale, up_distance, combine)

HERE = os.path.dirname(os.path.abspath(__file__))
FEATURES = ["Inbound_Kbps", "Outbound_Kbps", "Inbound_Pps", "Outbound_Pps"]
REQUIRED_COLUMNS = ["Timestamp", "Device", "Interface", "Label"] + FEATURES
MAX_GAP_SEC = 3

# Luật ngưỡng băng thông cũ, chỉ giữ làm baseline so sánh trong báo cáo.
BASE_THRESHOLD_KBPS = {"Router": 10000, "Switch": 10000, "Server": 30000}
BASE_WINDOW_ROWS = 40
BASE_MIN_SPIKES = 3

MIN_TRAIN_WINDOWS = 100


# ---------------------------------------------------------------------
# Dữ liệu
# ---------------------------------------------------------------------
def device_type(name):
    n = name.lower()
    if n.startswith("mik"):
        return "Router"
    if n.startswith("target") or "server" in n:
        return "Server"
    return "Switch"


def load_csv(path, only):
    """Trả về ({(device, interface): (t, X, y)}, số dòng bỏ qua). Chịu được file bị hỏng nhẹ (byte NUL, dòng thiếu cột)."""
    with open(path, "rb") as fb:
        raw = fb.read()
    nul = raw.count(b"\x00")
    if nul:
        print("Canh bao: %s co %d byte NUL, da bo qua" % (os.path.basename(path), nul))
        raw = raw.replace(b"\x00", b"")
    text = raw.decode("utf-8-sig", errors="replace")

    reader = csv.DictReader(io.StringIO(text, newline=""))
    missing = [c for c in REQUIRED_COLUMNS if c not in (reader.fieldnames or [])]
    if missing:
        sys.exit("File %s thieu cot: %s. Can cot: %s" % (path, ", ".join(missing), ", ".join(REQUIRED_COLUMNS)))

    rows, skipped = {}, 0
    while True:
        try:
            r = next(reader)
        except StopIteration:
            break
        except csv.Error:
            skipped += 1
            continue
        key = (r.get("Device") or "", r.get("Interface") or "")
        if only and "%s/%s" % key not in only:
            continue
        try:
            feats = [float(r[c]) for c in FEATURES]
            label = int(r["Label"])
            ts = np.datetime64(r["Timestamp"].replace(" ", "T"), "s").astype(np.int64)
        except (ValueError, TypeError, AttributeError):
            skipped += 1
            continue
        if label not in (0, 1) or not np.all(np.isfinite(feats)):
            skipped += 1
            continue
        rows.setdefault(key, []).append((int(ts), feats, label))

    data = {}
    for key, lst in rows.items():
        t = np.array([x[0] for x in lst], dtype=np.int64)
        order = np.argsort(t, kind="stable")
        X = np.array([x[1] for x in lst], dtype=np.float64)[order]
        y = np.array([x[2] for x in lst], dtype=np.int64)[order]
        data[key] = (t[order], X, y)
    return data, skipped


def make_blocks(data, window, block):
    blocks = []
    for key, (t, X, y) in data.items():
        cuts = np.where(np.diff(t) > MAX_GAP_SEC)[0] + 1
        for s, e in zip(np.r_[0, cuts], np.r_[cuts, len(t)]):
            for b in range(int(s), int(e), block):
                end = min(b + block, int(e))
                if end - b >= window + 10:
                    blocks.append({"key": key, "t": t[b:end], "X": X[b:end], "y": y[b:end]})
    return blocks


def split_blocks(blocks, window, seed):
    """Khối có tấn công -> toàn bộ vào test. Khối bình thường của MỖI cổng chia ~70/15/15 (train/val/test)."""
    rng = np.random.default_rng(seed)
    out = {"train": [], "val": [], "test": []}
    normal_by_key = {}
    for b in blocks:
        if b["y"][window - 1:].any():
            out["test"].append(b)
        else:
            normal_by_key.setdefault(b["key"], []).append(b)
    skipped = []
    for key, g in normal_by_key.items():
        n = len(g)
        if n < 2:
            skipped.append(key)
            continue
        n_part = max(1, int(round(0.15 * n)))
        n_test = n_part if n >= 3 else 0
        n_val = n_part if n >= 3 else 1
        for k, i in enumerate(rng.permutation(n)):
            part = "test" if k < n_test else "val" if k < n_test + n_val else "train"
            out[part].append(g[i])
    return out, skipped


def raw_windows(block, window):
    """Cửa sổ trượt (bước 1) THÔ trong một khối. Trả về (Xw (m,W,4), chỉ số dòng cuối)."""
    view = np.lib.stride_tricks.sliding_window_view(block["X"], window, axis=0)   # (m, 4, W)
    Xw = np.ascontiguousarray(view.transpose(0, 2, 1))
    return Xw, np.arange(window - 1, len(block["X"]))


def clean_window_mask(block, window):
    """True với cửa sổ không có dòng nào Label=1 (dùng làm dữ liệu 'bình thường' để học)."""
    return np.lib.stride_tricks.sliding_window_view(block["y"], window).max(axis=1) == 0


def clean_features(blocks, window):
    """Moi giay co Label=0 la mot mau hoc (toan bo du lieu binh thuong)."""
    parts = [row_features(b["X"][b["y"] == 0]) for b in blocks if (b["y"] == 0).any()]
    return np.concatenate(parts) if parts else np.empty((0, len(ROW_FEATURES)))


# ---------------------------------------------------------------------
# Chỉ số
# ---------------------------------------------------------------------
def _ratio(a, b):
    return float(a / b) if b > 0 else None


def confusion(y, flag):
    y, flag = np.asarray(y).astype(bool), np.asarray(flag).astype(bool)
    tp, fp = int((y & flag).sum()), int((~y & flag).sum())
    fn, tn = int((y & ~flag).sum()), int((~y & ~flag).sum())
    precision, recall, fpr = _ratio(tp, tp + fp), _ratio(tp, tp + fn), _ratio(fp, fp + tn)
    f1 = _ratio(2 * precision * recall, precision + recall) if precision and recall else None
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "fpr": fpr, "f1": f1}


def attack_runs(y):
    d = np.diff(np.r_[0, np.asarray(y, dtype=np.int64), 0])
    return list(zip(np.where(d == 1)[0], np.where(d == -1)[0] - 1))


def run_delays(t, y, flag, window):
    out = []
    for a, b in attack_runs(y):
        if a < window - 1:
            continue
        hit = np.where(flag[a:b + 1])[0]
        out.append(None if len(hit) == 0 else float(t[a + hit[0]] - t[a]))
    return out


def baseline_flags(X, dev_type):
    spike = (np.maximum(X[:, 0], X[:, 1]) >= BASE_THRESHOLD_KBPS[dev_type]).astype(np.int64)
    cs = np.cumsum(spike)
    before = np.r_[np.zeros(BASE_WINDOW_ROWS, dtype=np.int64), cs][:len(cs)]
    return (cs - before) >= BASE_MIN_SPIKES


def score_of(m, Xw):
    """Điểm bất thường 0..1 (>= OUT_THRESHOLD là bất thường), tính từ giây mới nhất của mỗi cửa sổ."""
    F = row_features(np.asarray(Xw)[:, -1, :])
    d, gate = up_distance(F, m["med"], m["scale"])
    return combine(-m["model"].score_samples(F), d, gate, m["thr_if"], m["thr_dist"])


def pick_threshold(scores_normal, target_fpr, margin):
    """Ngưỡng = phân vị (1 - target_fpr) của điểm trên dữ liệu bình thường, cộng biên an toàn, không thấp hơn 0.5."""
    q = float(np.quantile(scores_normal, 1 - target_fpr))
    return float(min(1.0, max(0.5, q) + margin))


def evaluate(blocks, window, models):
    ys, ai_flags, base_flags = [], [], []
    delays = {"ai": [], "base": []}
    for b in blocks:
        m = models.get(b["key"])
        if m is None:
            continue
        Xw, ends = raw_windows(b, window)
        n = len(b["y"])
        ai = np.zeros(n, dtype=bool)
        ai[ends] = score_of(m, Xw) >= OUT_THRESHOLD
        base = baseline_flags(b["X"], device_type(b["key"][0]))
        ys.append(b["y"][ends])
        ai_flags.append(ai[ends])
        base_flags.append(base[ends])
        delays["ai"] += run_delays(b["t"], b["y"], ai, window)
        delays["base"] += run_delays(b["t"], b["y"], base, window)
    if not ys:
        return None
    y = np.concatenate(ys)
    result = {}
    for name, flags in (("ai", ai_flags), ("base", base_flags)):
        r = confusion(y, np.concatenate(flags))
        d = delays[name]
        found = [x for x in d if x is not None]
        r.update({"attack_runs": len(d), "detected_runs": len(found),
                  "delay_median_s": float(np.median(found)) if found else None,
                  "delay_mean_s": float(np.mean(found)) if found else None})
        result[name] = r
    return result


def fmt(v, pct=False, unit=""):
    if v is None:
        return "n/a"
    return ("%.1f%%" % (100 * v)) if pct else ("%.1f%s" % (v, unit))


def print_report(title, res):
    print("\n=== %s ===" % title)
    if res is None:
        print("   (khong co du lieu test)")
        return
    print("%-26s %-16s %-16s" % ("", "Isolation Forest", "Luat nguong (cu)"))
    for label, k in (("Precision", "precision"), ("Recall", "recall"), ("FPR (bao nham)", "fpr"), ("F1", "f1")):
        print("%-26s %-16s %-16s" % (label, fmt(res["ai"][k], True), fmt(res["base"][k], True)))
    for name in ("ai", "base"):
        r = res[name]
        print("  [%s] TP=%d FP=%d FN=%d TN=%d | bat duoc %d/%d dot tan cong | tre trung vi %s, trung binh %s" % (
            "IF" if name == "ai" else "Nguong", r["tp"], r["fp"], r["fn"], r["tn"], r["detected_runs"],
            r["attack_runs"], fmt(r["delay_median_s"], unit="s"), fmt(r["delay_mean_s"], unit="s")))
    if res["ai"]["attack_runs"] == 0:
        print("  (tap test khong co dot tan cong nao: chi do duoc FPR. Hay thu them du lieu tan cong de do recall)")


# ---------------------------------------------------------------------
# Chương trình chính
# ---------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(description="Huan luyen Isolation Forest (khong giam sat) tu dataset.csv")
    ap.add_argument("--csv", default=os.path.join(HERE, "dataset.csv"))
    ap.add_argument("--out-dir", default=HERE)
    ap.add_argument("--window", type=int, default=10, help="so giay lich su detector giu lai (do muc bang thong ben vung)")
    ap.add_argument("--block", type=int, default=0, help="so dong moi khoi (mac dinh 300)")
    ap.add_argument("--trees", type=int, default=200, help="so cay Isolation Forest")
    ap.add_argument("--target-fpr", type=float, default=0.01, help="ty le bao nham toi da tren du lieu binh thuong cua cong")
    ap.add_argument("--margin", type=float, default=0.02, help="bien an toan cong them vao nguong cua Isolation Forest")
    ap.add_argument("--dist-margin", type=float, default=1.2, help="he so nhan vao nguong khoang cach phia tang (>= 1)")
    ap.add_argument("--only", default="", help='chi dung cac interface, vd "SW3/Ethernet1/2,Target_Server/..."')
    ap.add_argument("--thr-from", choices=["val", "all"], default="all",
                    help="'all' (mac dinh): nguong tu moi cua so binh thuong CHUA hoc (val + test), than trong hon, giam bao nham; "
                         "'val': chi tu val, de tap test do FPR khach quan")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args(argv)

    if args.window < 10:
        sys.exit("--window phai >= 10")
    block = args.block or 300
    only = {s.strip() for s in args.only.split(",") if s.strip()}

    if not os.path.exists(args.csv):
        sys.exit("Khong thay %s. Chay soar_app.py de thu du lieu truoc." % args.csv)
    data, skipped = load_csv(args.csv, only)
    if not data:
        sys.exit("Khong co dong du lieu hop le nao trong %s" % args.csv)
    print("Doc %s: %d interface, %d dong hop le, %d dong bi bo qua" % (
        os.path.basename(args.csv), len(data), sum(len(v[0]) for v in data.values()), skipped))
    for (dev, ifc), (t, X, y) in sorted(data.items()):
        print("   %-14s %-26s %7d dong, %6d dong tan cong (%.1f%%)" % (dev, ifc, len(t), y.sum(), 100 * y.mean()))

    blocks = make_blocks(data, args.window, block)

    parts, skipped_keys = split_blocks(blocks, args.window, args.seed)
    for key in skipped_keys:
        print("Bo qua %s: it hon 2 khoi du lieu binh thuong" % "/".join(key))

    # ---- huấn luyện: mỗi cổng một Isolation Forest, chỉ học dữ liệu bình thường ----
    models = {}
    print("\nHuan luyen tung cong (chi dung cua so binh thuong):")
    for key in sorted({b["key"] for b in parts["train"]}):
        Ftr = clean_features([b for b in parts["train"] if b["key"] == key], args.window)
        if len(Ftr) < MIN_TRAIN_WINDOWS:
            print("   %-40s BO QUA: chi co %d cua so binh thuong (can >= %d)" % ("/".join(key), len(Ftr), MIN_TRAIN_WINDOWS))
            continue
        model = IsolationForest(n_estimators=args.trees, contamination="auto", random_state=args.seed, n_jobs=1)
        model.fit(Ftr)
        med, scale = fit_scale(Ftr)
        # ngưỡng tự học: dùng dữ liệu bình thường CHƯA THẤY (val); thiếu thì dùng train
        use = parts["val"] + (parts["test"] if args.thr_from == "all" else [])
        Fva = clean_features([b for b in use if b["key"] == key], args.window)
        Fref = Fva if len(Fva) >= 50 else Ftr
        src = (args.thr_from if args.thr_from == "all" else "val") if len(Fva) >= 50 else "train"
        s_ref = -model.score_samples(Fref)
        d_ref, _ = up_distance(Fref, med, scale)
        q = 1 - args.target_fpr / 2          # chia deu ty le bao nham cho hai thanh phan
        thr_if = pick_threshold(s_ref, 1 - q, args.margin)
        thr_dist = max(float(np.quantile(d_ref, q)) * max(args.dist_margin, 1.0), 1e-6)
        models[key] = {"model": model, "med": med, "scale": scale, "thr_if": thr_if, "thr_dist": thr_dist,
                       "train_windows": int(len(Ftr)), "ref": src,
                       "normal_median": float(np.median(s_ref)), "normal_max": float(s_ref.max())}
        print("   %-40s %6d mau hoc | IF: trung vi %.3f, max %.3f, nguong %.3f | khoang cach tang: nguong %.2f (tu %s)" % (
            "/".join(key), len(Ftr), np.median(s_ref), s_ref.max(), thr_if, thr_dist, src))
    if not models:
        sys.exit("Khong co cong nao du du lieu binh thuong de huan luyen. "
                 "Hay thu them luu luong binh thuong (it nhat vai phut / cong, khong bam nhan tan cong).")

    # ---- đánh giá ----
    res_val = evaluate(parts["val"], args.window, models)
    res_test = evaluate(parts["test"], args.window, models)
    print_report("TAP TEST (du lieu mo hinh chua tung thay; khoi co tan cong chi nam o day)", res_test)
    if args.thr_from == "all":
        print("  LUU Y: nguong da lay tu ca val va test (--thr-from all) nen FPR tren tap test o tren KHONG con khach quan\n"
              "         (ngưỡng đã nhìn thấy các cửa sổ này). Muốn số FPR độc lập để báo cáo: chạy thêm --thr-from val.")

    # ---- lưu ----
    os.makedirs(args.out_dir, exist_ok=True)
    model_path = os.path.join(args.out_dir, "iforest_models.joblib")
    meta_path = os.path.join(args.out_dir, "iforest_meta.json")
    joblib.dump({"/".join(k): m["model"] for k, m in models.items()}, model_path)
    meta = {
        "created": time.strftime("%Y-%m-%d %H:%M:%S"),
        "window": args.window, "features": ROW_FEATURES, "algorithm": "IsolationForest + upward robust distance (unsupervised, per-interface, per-second samples)",
        "scoring": "if+updist-v2", "threshold": OUT_THRESHOLD,
        "target_fpr": args.target_fpr, "margin": args.margin, "dist_margin": args.dist_margin, "trees": args.trees,
        "ports": {"/".join(k): {"threshold": OUT_THRESHOLD, "thr_if": m["thr_if"], "thr_dist": m["thr_dist"],
                                "med": [float(x) for x in m["med"]], "scale": [float(x) for x in m["scale"]],
                                "train_windows": m["train_windows"], "threshold_from": m["ref"],
                                "normal_median": m["normal_median"], "normal_max": m["normal_max"]}
                  for k, m in models.items()},
        "data": {"csv": os.path.basename(args.csv)},
        "metrics_val": res_val, "metrics_test": res_test,
    }
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2, ensure_ascii=False)
    print("\nDa luu: %s\n        %s" % (model_path, meta_path))
    print("Dat detector.py cung thu muc voi soar_app.py. Nen chay thu o che do chi cham diem (khong chan port):\n"
          "        AI_MODE=shadow sudo -E python3 soar_app.py\n"
          "    Khi hai long thi chay binh thuong (mac dinh la enforce):\n"
          "        sudo -E python3 soar_app.py")


if __name__ == "__main__":
    main()
