"""G4 page-level reconstruction of the E11 key stores (revision v2, 2026-12-09).

The E11 databases themselves were not archived (only their sizes). The B-tree layout of a SQLite table depends on the
row ids and payload lengths, not on the payload bytes. This script therefore rebuilds every E11 key-store database with
the same SQLite version (3.50.4), schema, insertion order (one transaction), page size and VACUUM, from the per-key record
lengths in 16_Raw_Results/E11/load_<set>_<variant>.csv, filling each BLOB with random bytes. It then
  (1) compares the rebuilt file size with the archived size in sizes.json, and
  (2) parses the file format directly (no dbstat) to count leaf, interior and overflow pages, cells per leaf page, and
      overflow pages per record, separately for each record length.
Usage: python -I g4_sqlite_pages.py <E11 raw dir> <scratch dir> <out.json>
"""
import csv
import json
import os
import sqlite3
import sys
from collections import Counter, defaultdict
from pathlib import Path

RAW, SCR, OUT = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
SCR.mkdir(parents=True, exist_ok=True)
sizes = json.loads((RAW / "sizes.json").read_text())["sizes"]


def varint(b, i):
    v = 0
    for k in range(9):
        c = b[i + k]
        if k == 8:
            return (v << 8) | c, i + 9
        v = (v << 7) | (c & 0x7F)
        if c < 0x80:
            return v, i + k + 1


def analyse(path):
    data = path.read_bytes()
    U = int.from_bytes(data[16:18], "big") or 65536
    R = data[20]
    usable = U - R
    npages = len(data) // U
    con = sqlite3.connect(path)
    root = con.execute("SELECT rootpage FROM sqlite_master WHERE name='keys'").fetchone()[0]
    con.close()
    X = usable - 35
    M = ((usable - 12) * 32 // 255) - 23
    stats = {"page_size": U, "pages": npages, "leaf": 0, "interior": 0, "overflow": 0}
    cells_per_leaf = Counter()
    ovf_by_len = defaultdict(Counter)
    local_by_len = {}
    stack = [root]
    while stack:
        pg = stack.pop()
        off = (pg - 1) * U
        h = off + (100 if pg == 1 else 0)
        typ = data[h]
        ncell = int.from_bytes(data[h + 3:h + 5], "big")
        if typ == 0x05:
            stats["interior"] += 1
            stack.append(int.from_bytes(data[h + 8:h + 12], "big"))
            for c in range(ncell):
                p = int.from_bytes(data[h + 12 + 2 * c:h + 14 + 2 * c], "big")
                stack.append(int.from_bytes(data[off + p:off + p + 4], "big"))
        elif typ == 0x0D:
            stats["leaf"] += 1
            cells_per_leaf[ncell] += 1
            for c in range(ncell):
                p = off + int.from_bytes(data[h + 8 + 2 * c:h + 10 + 2 * c], "big")
                P, q = varint(data, p)
                _, q = varint(data, q)
                if P <= X:
                    local, nov = P, 0
                else:
                    K = M + ((P - M) % (usable - 4))
                    local = K if K <= X else M
                    nov = -(-(P - local) // (usable - 4))
                    nxt = int.from_bytes(data[q + local:q + local + 4], "big")
                    seen = 0
                    while nxt:                      # follow the chain to verify the count
                        seen += 1
                        nxt = int.from_bytes(data[(nxt - 1) * U:(nxt - 1) * U + 4], "big")
                    assert seen == nov, (P, local, seen, nov)
                stats["overflow"] += nov
                # the record payload = 2-byte record header + BLOB; group by BLOB length
                ovf_by_len[P][nov] += 1
                local_by_len[P] = local
        else:
            raise ValueError(f"unexpected page type {typ} at page {pg}")
    stats["cells_per_leaf"] = dict(sorted(cells_per_leaf.items()))
    stats["by_payload_length"] = {str(k): {"records": sum(v.values()), "overflow_pages_per_record": dict(v), "local_bytes": local_by_len[k]}
                                  for k, v in sorted(ovf_by_len.items())}
    stats["other_pages"] = npages - stats["leaf"] - stats["interior"] - stats["overflow"]
    return stats


res = {}
for f in sorted(RAW.glob("load_*.csv")):
    _, s, v = f.stem.split("_", 2)
    rows = list(csv.DictReader(f.open()))
    p = SCR / f"{s}_{v}.sqlite"
    if p.exists():
        p.unlink()
    con = sqlite3.connect(p, isolation_level=None)
    con.execute("CREATE TABLE keys(id INTEGER PRIMARY KEY, rec BLOB NOT NULL)")
    con.execute("BEGIN")
    for r in rows:
        con.execute("INSERT INTO keys(id, rec) VALUES (?, ?)", (int(r["id"]), os.urandom(int(r["rec_len"]))))
    con.execute("COMMIT")
    con.execute("VACUUM")
    con.close()
    st = analyse(p)
    archived = sizes[s][v]["file_bytes"]
    st["file_bytes_rebuilt"] = p.stat().st_size
    st["file_bytes_archived"] = archived
    st["size_match"] = st["file_bytes_rebuilt"] == archived
    st["bytes_per_key"] = st["file_bytes_rebuilt"] / len(rows)
    st["record_lengths"] = dict(sorted(Counter(int(r["rec_len"]) for r in rows).items()))
    res[f"{s}_{v}"] = st
    p.unlink()
    print(f"{s}_{v}: match={st['size_match']} pages={st['pages']} leaf={st['leaf']} interior={st['interior']} overflow={st['overflow']} "
          f"B/key={st['bytes_per_key']:.1f} cells/leaf={list(st['cells_per_leaf'].items())[:4]}", flush=True)
OUT.write_text(json.dumps(res, indent=1))
