"""Build the offline home-router/ONT firmware vulnerability table (crates/hng-engine/data/fwvuln.json.gz).

Sources (both treated as untrusted input, parsed as JSON only):
  * CVE List V5 (CVEProject/cvelistV5, CVE Program Terms of Use)
  * CISA Known Exploited Vulnerabilities catalog (cisagov/kev-data, CC0 1.0)

Usage (python3 stdlib only):
  git clone --depth 1 --no-checkout https://github.com/CVEProject/cvelistV5 /tmp/x/cvelist
  git clone --depth 1 https://github.com/cisagov/kev-data /tmp/x/kev
  python3 -I scripts/build_fwvuln.py /tmp/x/cvelist /tmp/x/kev/known_exploited_vulnerabilities.json \
      crates/hng-engine/data/fwvuln.json.gz --as-of 2026-12-12

<cvelist> may be a git clone (blobs are read with `git cat-file`, no checkout needed, so no file from
the repository is ever written to disk or executed) or a plain directory of CVE-*.json files
(for example the extracted "all CVEs" release zip).
"""
import gzip
import json
import os
import re
import subprocess
import sys

# ---------------------------------------------------------------- vendor / product filters
# canonical key -> (vendor regex on the record's vendor field, include regex on product or None = all,
#                   exclude regex on product or None, regex to find the vendor in free-text descriptions)
VENDORS = {
    "huawei": (
        r"huawei",
        r"\bhg\d|\bhn8|\beg8|\bea5|echolife|\bws\d{3,4}|\bax\d|\bb\d{3}|\be5\d{3}|\bont\b|router|wi-?fi|\bcpe\b|\bhs8|\bhg\b",
        r"phone|harmony|emui|mate|p\d0|nova|honor|server|fusion|ar\d{3,4}|usg|\bs\d{4}|cloudengine|eudemon|oceanstor|manager|watch|band|laptop|matebook|smart screen|tv",
        r"\bhuawei\b",
    ),
    "zte": (
        r"\bzte\b",
        r"zxhn|\bf\d{3,4}|\bh\d{3,4}|\bmf\d|zxv10 ?h|\bmc\d{3}|router|\bont\b|\bcpe\b|gpon|wi-?fi|\be\d{4}",
        r"zxa10|zxr10|zxcloud|zxun|phone|axon|blade|nubia|zxmp|zxone|zxsdr|zenic|unitrans|smart ?view",
        r"\bzte\b",
    ),
    "fiberhome": (r"fiber ?home", None, r"camera|server|switch", r"\bfiber ?home\b"),
    "tplink": (
        r"tp-?link|tp link",
        None,
        r"^(n|ac|ax|be)\d{3,5}$|tapo|kasa|\bnc\d|\bhs\d|\bkp\d|\bkl\d|\bkc\d|vigi|camera|\bipc|\bnvr|plug|bulb|tl-sg|tl-sf|jetstream|omada|\beap\d|\bt\d{4}|software|\bapp\b|tether|\bsg\d|\bsx\d|festa",
        r"\btp-?link\b",
    ),
    "xiaomi": (
        r"xiaomi|miwifi",
        r"router|miwifi|mi ?wi-?fi|\bax\d|\bra\d|\br\d[a-z0-9]*\b|\bcr\d|\brb\d|\brd\d|\bbe\d{4}|\bac2100|\br3",
        r"phone|android|miui|hyperos|\bapp\b|camera|\btv\b|scooter|vacuum|browser|getapps|wallet|note|security center|\bk\d0|cloud|account|home|ai ?speaker",
        r"\bxiaomi\b|\bmiwifi\b|\bredmi\b",
    ),
    "tenda": (r"\btenda\b", None, r"camera|\bcp\d|\bct\d|\bapp\b|\bic\d", r"\btenda\b"),
    "mercury": (
        r"^mercury",
        r"\bmw\d|\bmac\d|\bd\d{3}|router|\bmr\d|\bmd\d|\bmer\d|\bmipc",
        r"interactive|loadrunner|quality|mail|ipc|camera",
        r"\bmercury\b",
    ),
    "asus": (
        r"\basus",
        r"\brt-|\bgt-|zenwifi|tuf[- ]?(gaming )?ax|\brp-|\b4g-|\bdsl-|router|asuswrt|\bxt\d|\bxd\d|\bbrt-|lyra|blue ?cave|aicloud|\bgs-ax|\bet\d|\bbq16|\bpl-",
        r"armoury|laptop|bios|myasus|driver|motherboard|zenbook|vivobook|webstorage|control center|ez ?flash|aura|livedash|gpu ?tweak|smart ?gesture|\bapp\b",
        r"\basus\b",
    ),
    "netgear": (
        r"netgear",
        r"\br\d{4}|\brax|\brbr|\brbs|\brbk|\brbw|\bwnr|\bwndr|\bdgn|\bd\d{4}|\bxr\d|\bac\d{4}|\bex\d{4}|\bcax|\bcbr|\bc\d{4}|\bdc\d|\blax|\bmr\d|nighthawk|orbi|router|\bjnr|\bjwnr|\bwn\d|\bdm\d|\blb\d|\bmk\d|\baex|\bms\d|\brs\d|\bcm\d|\bwgr|\bwpn|\bdgnd|\bwac\d|\bmbr|\bpr\d",
        r"prosafe|\bgs\d|\bjgs|\bm4\d|readynas|arlo|meural|switch|\bnms|insight|\bnmb|\bapp\b",
        r"\bnetgear\b",
    ),
    "dlink": (
        r"d-?link",
        r"\bdir|\bdsl|\bdwr|\bdvg|covr|\bdap|\bdwl|\bdsr|\bg\d{3}|\bm\d{2}\b|\br\d{2}\b|\bdhp|\bdva|\bdwm|eagle|router|go-rt|\be\d{2}\b|\bebr|\bdi-",
        r"\bdcs|\bdns-|\bdnr|\bdss|camera|\bnas\b|\bdgs|\bdes-|\bdxs|switch|d-view|\bapp\b|sharecenter|\bdph|\bdcs",
        r"\bd-?link\b",
    ),
    "totolink": (r"totolink", None, r"camera", r"\btotolink\b"),
    "h3c": (
        r"\bh3c\b",
        r"magic|\bnx\d|\bb\d|\bbx\d|\bgr-|\ber\d|\bmini|\bn\d|router|\btx\d|\br\d{3}|\bh\d|\bwa\d|\bgr\d|\bec\d",
        r"\bimc\b|secpath|\bs\d{4}|\buis\b|\bcas\b|\bcvm\b|workspace|switch|firewall|server",
        r"\bh3c\b",
    ),
    "ruijie": (
        r"ruijie",
        r"rg-ew|reyee|rg-eg|eweb|\bew\d|rg-nbr|router|rg-bcr|rg-ws|\bx\d{2}\b|\bmr\d|rg-ew|rg-e\w*\d|\beg\d",
        r"rg-s\d|rg-ap\d|switch|rg-uac|\bnbs|campus|cloud|rg-ws\d{4}",
        r"\bruijie\b",
    ),
    "nokia_sbell": (
        r"nokia|shanghai bell|alcatel",
        r"\bg-\d{3}|\bont\b|gpon|router|beacon|wi-?fi|\bi-\d{3}|\bxs-|\bha-0",
        r"phone|android|netact|\bnsp\b|service router|\bsr\b|7750|7450|1830|airscale|\bflexi",
        r"\bnokia\b|\bshanghai bell\b",
    ),
    "skyworth": (r"skyworth", r"router|\bont\b|gpon|\bgn\d|\brt\d|modem|\bdt\d|\bwr\d|\bcpe", r"\btv\b|android", r"\bskyworth\b"),
}
COMPILED = {k: tuple(re.compile(p, re.I) if p else None for p in v) for k, v in VENDORS.items()}
# quick byte prefilter before JSON parsing
PREFILTER = re.compile(
    rb"huawei|zte|fiber ?home|tp-?link|tp link|xiaomi|miwifi|redmi|tenda|mercury|asus|netgear|d-?link|totolink|h3c|ruijie|nokia|shanghai bell|alcatel|skyworth",
    re.I,
)
NA = {"", "n/a", "na", "-", "*", "unknown", "none"}

# ---------------------------------------------------------------- description model extraction
SERIES = {
    "archer", "deco", "magic", "miwifi", "redmi", "nighthawk", "orbi", "echolife", "zxhn", "router",
    "mi", "zenwifi", "rog", "rapture", "tuf", "covr", "eagle", "lyra", "reyee", "smart", "wifi", "wi-fi",
    "mesh", "mercusys", "aimesh",
}
MODEL_TOKEN = re.compile(r"^[A-Za-z][A-Za-z\-_]{0,12}\d[A-Za-z0-9\-_+]*$|^\d+[A-Za-z][A-Za-z0-9\-_+]*$")
# words allowed between the vendor name and the first model ("D-Link products such as DIR-655C")
LEAD_FILLER = {"products", "product", "such", "as", "devices", "device", "routers", "series", "models", "model",
               "including", "gigabit", "wireless", "the"}
VERSIONISH = re.compile(r"^(v|ver|version)?\d+([._]\d+)+.*$|^v\d+(\.\d+)?$|^\d+$|^(19|20)\d\d$|^cve-", re.I)
HWREV = re.compile(r"^\(?v\d+(\.\d+)?\)?$", re.I)


def desc_models(vkey, text):
    """Model names (with the firmware version written right after them, if any) that follow the vendor
    name in a free-text description, e.g. "Tenda AC21 V16.03.08.15 is vulnerable ..." ->
    [("AC21", "V16.03.08.15")]."""
    for m in COMPILED[vkey][3].finditer(text):
        out = _models_after(text[m.end(): m.end() + 160])
        if out:
            return out
    return []


def _models_after(tail):
    toks = re.split(r"[\s,;()]+", tail)
    out, pending = [], []
    for raw in toks:
        tok = raw.strip(".:'\"")
        if not tok:
            continue
        low = tok.lower()
        if low in ("and", "or", "/", "&"):
            continue
        if not out and not pending and low in LEAD_FILLER:
            continue
        if low in SERIES:
            pending.append(tok)
            continue
        if HWREV.match(tok) and out:
            continue
        if VERSIONISH.match(tok):
            # a firmware version written right after the model(s): "Tenda AC21 V16.03.08.15"
            if out and re.match(r"^v?\d+(\.\d+){1,}[\w.\-]*$", tok, re.I):
                out = [(mdl, ver or tok) for mdl, ver in out]
            break
        if not MODEL_TOKEN.match(tok):
            break
        out.append((" ".join(pending + [tok]), None))
        pending = []
        if len(out) >= 8:
            break
    return out


AFFECTS = re.compile(r"This affects (.+?)(?:\.\s|\.$|$)", re.S)
AFFECTS_ITEM = re.compile(r"^([A-Za-z]{1,8}[\w\-+]*\d[\w\-+]*)\s+before\s+(v?\d+(?:\.\d+)+[\w.\-]*)$", re.I)


DESC_RANGE = re.compile(
    r"\b(before|prior to|through|up to|and earlier than)\s+(?:version\s+|firmware\s+)?"
    r"(v?\d+(?:\.\d+)+(?:[ _](?:build|rel)[ .]?\d+(?:\s+rel\.?\s*\d+)?)?[\w.\-]*?)(?=[\s,;)]|\.\s|\.$|$)",
    re.I,
)


def desc_range(text):
    """A single "before X" / "through X" firmware bound written in the description, or None when there is
    none or more than one (then it is ambiguous which model it belongs to)."""
    found = {(m.group(1).lower(), m.group(2).rstrip(".")) for m in DESC_RANGE.finditer(text)}
    if len(found) != 1:
        return None
    kind, ver = found.pop()
    if kind in ("through", "up to"):
        return {"version": "0", "lessThanOrEqual": ver, "status": "affected"}
    return {"version": "0", "lessThan": ver, "status": "affected"}


def affects_list(text):
    """NETGEAR-style "This affects R7000 before 1.0.9.42, R6400 before 1.0.1.52, and ..." lists."""
    m = AFFECTS.search(text)
    if not m:
        return []
    out = []
    for item in re.split(r",\s*(?:and\s+)?|\s+and\s+", m.group(1)):
        im = AFFECTS_ITEM.match(item.strip())
        if im:
            out.append((im.group(1), im.group(2)))
    return out


# ---------------------------------------------------------------- helpers
def vendor_key(vendor):
    v = (vendor or "").strip()
    if v.lower() in NA:
        return None
    for k, (vre, _inc, _exc, _d) in COMPILED.items():
        if vre.search(v):
            return k
    return None


def product_ok(vkey, product):
    _vre, inc, exc, _d = COMPILED[vkey]
    p = product or ""
    if p.lower().strip() in NA:
        return False
    if exc and exc.search(p):
        return False
    if inc and not inc.search(p):
        return False
    return any(c.isdigit() for c in p) or bool(inc and inc.search(p))


def clean_product(p):
    p = re.sub(r"[_ ]firmware$", "", (p or "").strip(), flags=re.I)
    return p.replace("_", " ").strip()[:80]


def short(s, n=200):
    s = " ".join((s or "").split())
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


def en_desc(cont):
    for d in cont.get("descriptions") or []:
        if (d.get("lang") or "").lower().startswith("en"):
            return d.get("value") or ""
    ds = cont.get("descriptions") or []
    return ds[0].get("value", "") if ds else ""


def cvss_of(containers):
    best = None
    pref = {"cvssV3_1": 4, "cvssV3_0": 3, "cvssV4_0": 2, "cvssV2_0": 1}
    for c in containers:
        for m in c.get("metrics") or []:
            for k, rank in pref.items():
                x = m.get(k)
                if isinstance(x, dict) and isinstance(x.get("baseScore"), (int, float)):
                    cand = (rank, float(x["baseScore"]), x.get("baseSeverity") or "", k)
                    if best is None or cand[:2] > best[:2]:
                        best = cand
    if not best:
        return None, None, None
    sev = best[2] or ""
    if not sev:  # CVSS v2 records have no baseSeverity; derive it
        s = best[1]
        sev = "HIGH" if s >= 7 else "MEDIUM" if s >= 4 else "LOW"
    return best[1], sev.upper(), best[3].replace("cvssV", "").replace("_", ".")


def versions_of(a):
    out = []
    for v in a.get("versions") or []:
        e = {}
        for k in ("version", "lessThan", "lessThanOrEqual", "versionType", "status"):
            if isinstance(v.get(k), str) and v[k].strip():
                e[k] = short(v[k], 80)
        if e:
            out.append(e)
    return out[:20]


def process(rec, kev, stats):
    meta = rec.get("cveMetadata") or {}
    if meta.get("state") != "PUBLISHED":
        return None
    cid = meta.get("cveId")
    conts = rec.get("containers") or {}
    cna = conts.get("cna") or {}
    adps = conts.get("adp") or []
    aff = []
    seen = set()
    for src, cont in [("cna", cna)] + [("adp", a) for a in adps]:
        for a in cont.get("affected") or []:
            vk = vendor_key(a.get("vendor"))
            if not vk:
                continue
            prod = clean_product(a.get("product"))
            if not product_ok(vk, prod):
                continue
            key = (vk, prod.lower(), src)
            if key in seen:
                continue
            seen.add(key)
            e = {"b": vk, "vendor": short(a.get("vendor"), 60), "product": prod, "src": src}
            if a.get("defaultStatus"):
                e["def"] = a["defaultStatus"]
            vs = versions_of(a)
            if vs:
                e["ver"] = vs
            aff.append(e)
    desc = en_desc(cna)
    # products without any digit ("Router", "Xiaomi Router", "Multiple Routers") cannot be matched
    # to a model; replace them with model names from the description below.
    generic = {a["b"] for a in aff if not any(c.isdigit() for c in a["product"])}
    aff = [a for a in aff if any(c.isdigit() for c in a["product"])]
    if not aff:
        # vendor/product "n/a" (typical for older MITRE-assigned records): fall back to the model names
        # written in the description. Only a version written right after the model or an explicit
        # "MODEL before VERSION" list is kept; nothing else is inferred from free text.
        cands = []
        rng = desc_range(desc)
        for vk in COMPILED:
            if generic and vk not in generic:
                continue
            for mdl, ver in desc_models(vk, desc):
                cands.append((vk, mdl, {"version": ver, "status": "affected"} if ver else rng))
            if COMPILED[vk][3].search(desc):
                for mdl, ver in affects_list(desc):
                    cands.append((vk, mdl, {"version": "0", "lessThan": ver, "status": "affected"}))
        for vk, mdl, ver in cands:
            if product_ok(vk, mdl) and (vk, mdl.lower()) not in seen:
                seen.add((vk, mdl.lower()))
                e = {"b": vk, "vendor": "", "product": mdl[:80], "src": "desc"}
                if ver:
                    e["ver"] = [ver]
                aff.append(e)
    if not aff:
        return None
    score, sev, cver = cvss_of([cna] + adps)
    out = {
        "id": cid,
        "pub": (meta.get("datePublished") or "")[:10],
        "desc": short(desc),
        "aff": aff,
    }
    if score is not None:
        out["cvss"] = score
        out["sev"] = sev
        out["cvv"] = cver
    if cid in kev:
        out["kev"] = kev[cid]
        stats["kev"] += 1
    for b in {a["b"] for a in aff}:
        stats.setdefault(b, 0)
        stats[b] += 1
    return out


def iter_git(repo):
    ls = subprocess.run(
        ["git", "-C", repo, "ls-tree", "-r", "HEAD", "cves"], check=True, capture_output=True, text=True
    ).stdout
    shas = [line.split()[2] for line in ls.splitlines() if line.endswith(".json") and "/CVE-" in line]
    p = subprocess.Popen(["git", "-C", repo, "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def feed():
        for s in shas:
            p.stdin.write((s + "\n").encode())
        p.stdin.close()

    import threading

    threading.Thread(target=feed, daemon=True).start()
    for _ in shas:
        hdr = p.stdout.readline().split()
        size = int(hdr[2])
        data = p.stdout.read(size)
        p.stdout.read(1)
        yield data
    p.wait()


def iter_dir(root):
    for dp, _dn, fns in os.walk(root):
        for fn in fns:
            if fn.startswith("CVE-") and fn.endswith(".json"):
                with open(os.path.join(dp, fn), "rb") as f:
                    yield f.read()


def main():
    args = sys.argv[1:]
    as_of = "unknown"
    if "--as-of" in args:
        i = args.index("--as-of")
        as_of = args[i + 1]
        del args[i: i + 2]
    cvelist, kevfile, outfile = args
    kd = json.load(open(kevfile, encoding="utf-8"))
    kev = {v["cveID"]: v.get("dateAdded", "") for v in kd.get("vulnerabilities", [])}
    stats = {"kev": 0}
    it = iter_git(cvelist) if os.path.isdir(os.path.join(cvelist, ".git")) else iter_dir(cvelist)
    recs, total = [], 0
    for data in it:
        total += 1
        if not PREFILTER.search(data):
            continue
        try:
            rec = json.loads(data)
        except ValueError:
            continue
        r = process(rec, kev, stats)
        if r:
            recs.append(r)
    recs.sort(key=lambda r: [int(x) if x.isdigit() else x for x in r["id"].split("-")])
    doc = {
        "as_of": as_of,
        "kev_catalog": kd.get("catalogVersion", ""),
        "count": len(recs),
        "records": recs,
    }
    with gzip.GzipFile(outfile, "wb", compresslevel=9, mtime=0) as f:
        f.write(json.dumps(doc, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    print(f"scanned {total} CVE records, kept {len(recs)}; per brand: {json.dumps(stats, sort_keys=True)}")


if __name__ == "__main__":
    main()
