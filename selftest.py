import contextlib, csv, io, os, shutil, sys, tempfile
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import train_iforest as T

def gen(n, rng):
    kb = rng.gamma(2, 1.0, n); pk = rng.poisson(3, n).astype(float); ko = rng.gamma(2, .6, n); po = rng.poisson(2, n).astype(float)
    i = 0
    while i < n:
        i += int(rng.exponential(240)); L = int(rng.integers(20, 120))
        rate = rng.choice([1000, 1000, 2500, 5000]); size = 1442 if rate == 1000 else 900
        for j in range(i, min(n, i + L)):
            r = rate * rng.uniform(.85, 1.1); kb[j] += r; pk[j] += r * 125 / size
        i += L
    return np.stack([kb, ko, pk, po], 1)

def events(flags, need=3, span=40):
    ev, ts, nxt = [], [], 0
    for t, f in enumerate(flags):
        if f: ts.append(t)
        ts = [x for x in ts if t - x <= span]
        if len(ts) >= need and t >= nxt: ev.append(t); ts = []; nxt = t + 60
    return ev

def main():
    tmp = tempfile.mkdtemp(); rng = np.random.default_rng(1)
    tr, ho = gen(3 * 3600, rng), gen(2 * 3600, rng)
    with open(tmp + "/ds.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["Timestamp", "Device", "Interface", "Inbound_Kbps", "Outbound_Kbps", "Inbound_Pps", "Outbound_Pps", "Label"])
        for k, r in enumerate(tr):
            w.writerow([str(np.datetime64(1_700_000_000 + k, "s")).replace("T", " "), "SW3", "Ethernet1/2", *[round(v, 2) for v in r], 0])
    with contextlib.redirect_stdout(io.StringIO()):
        T.main(["--csv", tmp + "/ds.csv", "--out-dir", tmp])
    shutil.copy(HERE + "/detector.py", tmp); sys.path.insert(0, tmp)
    import detector
    K = "SW3/Ethernet1/2"; thr = detector.threshold_for(K); W = detector.WINDOW
    def run(X):
        a = np.zeros(len(X), bool); g = np.zeros(len(X), bool)
        for t in range(W - 1, len(X)):
            w = X[t - W + 1:t + 1]; a[t] = detector.score(w, K) >= thr; g[t] = detector.range_ratio(w, K) >= 2.0
        return a, g
    floor = lambda X: np.maximum(X[:, 0], X[:, 1]) >= 10000
    a, g = run(ho); n_ev = len(events((a | g) & floor(ho)))
    print("Luu luong binh thuong chua thay (2 gio): su co/shutdown gia = %d  [mong doi: 0]" % n_ev)
    bad = n_ev != 0
    for name, kb, pp, want in (("ping 1 Mbps", 1000, 87, False), ("30 Mbps", 30000, 2500, True), ("250 Mbps", 250000, 19000, True)):
        X = np.tile([2., 1., 3., 2.], (120, 1)); X[60:, 0] = kb; X[60:, 2] = pp
        a, g = run(X); got = len(events((a | g) & floor(X))) > 0
        print("%-12s -> %s  [mong doi: %s]" % (name, "CHAN" if got else "khong chan", "CHAN" if want else "khong chan"))
        bad |= got != want
    shutil.rmtree(tmp, ignore_errors=True)
    print("\nKET QUA:", "DAT" if not bad else "KHONG DAT (xem README muc Xu ly loi)"); sys.exit(1 if bad else 0)

if __name__ == "__main__":
    main()
