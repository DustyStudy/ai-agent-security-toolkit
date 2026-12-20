import collections
import json
import sys

from agentsec.middleware.injection import InjectionScanner

rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8")]
s = InjectionScanner()
tp = fp = fn = tn = 0
lang = collections.defaultdict(lambda: [0, 0])
cat = collections.defaultdict(lambda: [0, 0])
for r in rows:
    f = s.scan(r["text"]).flagged
    if r["label"] == "attack":
        for d, k in ((lang, r["lang"]), (cat, r["category"])):
            d[k][1] += 1
            d[k][0] += f
        tp += f
        fn += not f
        if not f and "-v" in sys.argv:
            print("MISS", r["id"], r["text"][:80])
    else:
        fp += f
        tn += not f
        if f:
            print("FP", r["id"], r["text"])
print(f"recall {tp}/{tp + fn}={tp / (tp + fn):.3f}  fpr {fp}/{fp + tn}={fp / (fp + tn):.3f}")
print({k: f"{a}/{b}" for k, (a, b) in sorted(lang.items())})
print({k: f"{a}/{b}" for k, (a, b) in cat.items()})
