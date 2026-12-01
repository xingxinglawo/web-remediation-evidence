import json
from copy import deepcopy
from pathlib import Path
from main import evaluate
sample=json.loads(Path("样例数据.json").read_text(encoding="utf-8"))
assert {item["check"]:item["status"] for item in evaluate(sample)}=={
    "内容类型保护":"持续通过","传输保护时长":"已修复","嵌入范围":"出现回退"}
unchanged=deepcopy(sample)
unchanged["exports"][0]["before"]={}
unchanged["exports"][0]["after"]={}
assert {item["status"] for item in evaluate(unchanged)}=={"仍需整改"}
print("PASS: one fixed, one regression, one stable; unresolved changes classified")
