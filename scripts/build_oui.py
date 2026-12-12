"""Convert the IEEE OUI JSON (npm package oui-data, BSD-2-Clause, data from IEEE) to a compact gzip TSV.
Usage: python3 -I build_oui.py <index.json> <out.tsv.gz>"""
import gzip, json, sys
src, out = sys.argv[1], sys.argv[2]
d = json.load(open(src, encoding="utf-8"))
lines = []
for k, v in d.items():
    k = k.strip().upper()
    if not all(c in "0123456789ABCDEF" for c in k) or len(k) not in (6, 7, 9):
        continue
    name = v.split("\n", 1)[0].strip().replace("\t", " ")
    lines.append(f"{k}\t{name}")
lines.sort()
with gzip.open(out, "wt", encoding="utf-8", compresslevel=9) as f:
    f.write("\n".join(lines) + "\n")
print(len(lines), "entries")
