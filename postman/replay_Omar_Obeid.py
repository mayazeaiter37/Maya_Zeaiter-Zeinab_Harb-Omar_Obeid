# Omar Obeid - Sprint II
# Replays postman/Omar_Obeid_Sprint2.postman_collection.json against the running services and checks each
# request's asserted status code. Usage: replay.py collection.json provider_key_file log.txt
import json, re, sys, urllib.error, urllib.request
coll = json.load(open(sys.argv[1]))
vars_ = {v["key"]: v["value"] for v in coll["variable"]}
vars_["provider_key"] = open(sys.argv[2]).read().strip()
sub = lambda s: re.sub(r"\{\{(\w+)\}\}", lambda m: str(vars_.get(m.group(1), "")), s)
ok = total = 0
log = open(sys.argv[3], "w")
for folder in coll["item"]:
    print(f"\n## {folder['name']}"); log.write(f"\n## {folder['name']}\n")
    for item in folder["item"]:
        total += 1
        script = "\n".join(item["event"][0]["script"]["exec"])
        expected = int(re.search(r"have\.status\((\d+)\)", script).group(1))
        save = re.search(r"collectionVariables\.set\('(\w+)', pm\.response\.json\(\)\.([\w.]+)\)", script)
        r = item["request"]
        headers = {h["key"]: sub(h["value"]) for h in r["header"]}
        data = sub(r["body"]["raw"]).encode() if "body" in r else None
        rq = urllib.request.Request(sub(r["url"]).replace(" ", "%20"), data=data, method=r["method"], headers=headers)
        try:
            resp = urllib.request.urlopen(rq, timeout=30); code, body = resp.status, resp.read()
        except urllib.error.HTTPError as e:
            code, body = e.code, e.read()
        try:
            js = json.loads(body)
        except Exception:
            js = None
        if save and isinstance(js, dict):
            cur = js
            for part in save.group(2).split("."):
                cur = cur.get(part) if isinstance(cur, dict) else None
            if cur is not None:
                vars_[save.group(1)] = cur
        good = code == expected; ok += good
        msg = js.get("message") if isinstance(js, dict) else None
        line = f"{'PASS' if good else 'FAIL'} {code} (expected {expected}) {item['name']} :: {msg}"
        print(line); log.write(line + "\n" + json.dumps(js, indent=1)[:4000] + "\n")
print(f"\n{ok}/{total} requests returned the expected status code")
log.write(f"\n{ok}/{total} requests returned the expected status code\n")
