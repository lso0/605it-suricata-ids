#!/usr/bin/env python3
# analyse.py SET... : summarise EVE alerts per rule set. Analysis tooling set up with Claude (declared in the AI Use Statement).
import json, sys, subprocess, collections, os
LABELS = {"FTP-BruteForce": 193360, "SSH-Bruteforce": 187589, "Benign": 667626}
VICTIM = "172.31.69.25"
B = os.path.expanduser("~/px/uni/suricata/out")
import glob
def load(s):
    for fn in sorted(glob.glob(f"{B}/{s}/[0-9]*/eve.json*")):
        fh = subprocess.Popen(["zstdcat", fn], stdout=subprocess.PIPE, text=True).stdout if fn.endswith(".zst") else open(fn)
        for l in fh:
            if '"event_type":"alert"' in l and 'invalid checksum' not in l:
                yield json.loads(l)
            elif 'invalid checksum' in l:
                CK[0] += 1
res = {}
CK = [0]
for s in sys.argv[1:]:
    CK[0] = 0
    att = collections.defaultdict(set); sig = collections.Counter(); fa = collections.Counter(); fa_sig = collections.Counter()
    first = {}; n = 0; pair = collections.Counter()
    for e in load(s):
        n += 1
        a = e["alert"]; src, dst, dp = e.get("src_ip"), e.get("dest_ip"), e.get("dest_port")
        sp = e.get("src_port")
        pair[(src, dst, dp)] += 1
        kind = None
        if VICTIM in (src, dst) and 21 in (dp, sp): kind = "FTP-BruteForce"
        if VICTIM in (src, dst) and 22 in (dp, sp): kind = "SSH-Bruteforce"
        ext = src if dst == VICTIM else dst
        if kind and not (ext or "").startswith("172.31."):
            att[kind].add(e.get("flow_id")); sig[(kind, a["signature"])] += 1
            first.setdefault(kind, e["timestamp"]); first[kind] = min(first[kind], e["timestamp"])
        else:
            cat = "checksum (capture offload)" if "checksum" in a["signature"] else a.get("category") or "none"
            fa[cat] += 1; fa_sig[a["signature"]] += 1
    res[s] = {"alerts": n + CK[0], "checksum_alerts": CK[0],
              "attack": {k: {"labelled_flows": LABELS[k], "alerted_flows": len(att[k]),
                             "rate": round(100 * len(att[k]) / LABELS[k], 2), "first_alert": first.get(k),
                             "signatures": [[x[1], c] for x, c in sig.most_common() if x[0] == k][:6]} for k in ("FTP-BruteForce", "SSH-Bruteforce")},
              "other_alerts": sum(fa.values()), "other_by_category": fa.most_common(10), "other_top_signatures": fa_sig.most_common(12),
              "top_pairs": [[list(k), v] for k, v in pair.most_common(8)]}
json.dump(res, open(f"{B}/summary.json", "w"), indent=1)
print(json.dumps(res, indent=1))
