"""Compare exported sample response policies with local defensive acceptance rules."""
import re

def checks(headers):
    fields={key.lower():value.strip().lower() for key,value in headers.items()}
    csp=fields.get("content-security-policy","")
    directives=[part.split() for part in csp.split(";") if part.strip()]
    frame=[part[1:] for part in directives if part[0]=="frame-ancestors"]
    transport=fields.get("strict-transport-security","")
    age=re.search(r"(?:^|;)\s*max-age\s*=\s*(\d{1,12})\s*(?=;|$)",transport)
    return {
        "内容类型保护":fields.get("x-content-type-options")=="nosniff",
        "传输保护时长":bool(age and int(age.group(1))>=180*86400),
        "嵌入范围":len(frame)==1 and frame[0] in (["'none'"],["'self'"]),
    }

def evaluate(source):
    report=[]
    for case in source["exports"]:
        first,last=checks(case["before"]),checks(case["after"])
        for check,old in first.items():
            new=last[check]
            if old and not new:
                status="出现回退"
            elif not old and new:
                status="已修复"
            elif new:
                status="持续通过"
            else:
                status="仍需整改"
            report.append({"asset":case["asset_id"],"check":check,"status":status})
    return report

if __name__=="__main__":
    import argparse
    import json
    from pathlib import Path
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample",nargs="?",type=Path,default=Path(__file__).with_name("样例数据.json"))
    print(json.dumps(evaluate(json.loads(parser.parse_args().sample.read_text(encoding="utf-8"))),
        ensure_ascii=False,indent=2))
