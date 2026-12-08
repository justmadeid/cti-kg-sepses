import json, sys, hashlib
sys.path.insert(0, sys.argv[1] + "/code/scripts")
import exp10_petakan_stones as m
st = m.Stones()
objs = json.load(open(sys.argv[1] + "/satu.json"))["objects"]
nama = {o["id"]: o.get("name", "") for o in objs}
p = m.Pemeta(st, nama)
tr = []
for o in objs:
    tr += p.objek(o, True)
lines = sorted({" ".join(t.n3() for t in x) for x in tr})
print(len(st.kelas), len(lines), hashlib.sha256("\n".join(lines).encode()).hexdigest()[:16])
