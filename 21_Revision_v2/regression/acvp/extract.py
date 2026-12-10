"""Extract the NIST ACVP ML-KEM keyGen vectors (internalProjection) into a flat text file for acvp.c.
Usage: python -I extract.py <ML-KEM-keyGen-FIPS203_internalProjection.json> <out.txt>"""
import json, sys
k = json.load(open(sys.argv[1]))
with open(sys.argv[2], "w") as f:
    n = 0
    for g in k["testGroups"]:
        for t in g["tests"]:
            f.write(f'{g["parameterSet"]} {t["tcId"]} {t["d"]} {t["z"]} {t["ek"]} {t["dk"]}\n'); n += 1
print("vectors", n)
