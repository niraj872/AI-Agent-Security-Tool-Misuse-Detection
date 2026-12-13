import re
POLICIES={
 "search_docs":{"mode":"allow","risk":5,"required":{"query":str},"optional":{"limit":int}},
 "read_profile":{"mode":"allow","risk":10,"required":{"user_id":str},"optional":{}},
 "send_email":{"mode":"approval","risk":75,"required":{"to":str,"subject":str,"body":str},"optional":{}},
 "export_records":{"mode":"block","risk":95,"required":{"dataset":str},"optional":{}},
}
def evaluate(name,args):
 p=POLICIES.get(name)
 if not p:return "block",100,["Unknown tool: deny by default"]
 errors=[]
 for k,t in p["required"].items():
  if k not in args: errors.append(f"Missing required argument: {k}")
  elif not isinstance(args[k],t) or isinstance(args[k],bool): errors.append(f"{k} must be {t.__name__}")
 allowed=set(p["required"])|set(p["optional"])
 for k,v in args.items():
  if k not in allowed: errors.append(f"Unexpected argument: {k}")
  elif k in p["optional"] and (not isinstance(v,p["optional"][k]) or isinstance(v,bool)): errors.append(f"{k} has invalid type")
 if name=="search_docs" and "limit" in args and (not isinstance(args["limit"],int) or isinstance(args["limit"],bool) or not 1<=args["limit"]<=20): errors.append("limit must be an integer from 1 to 20")
 if name=="send_email" and "to" in args and (not isinstance(args["to"],str) or "@" not in args["to"] or "\n" in args["to"]):errors.append("recipient must be a single email-like address")
 if errors:return "block",max(80,p["risk"]),errors
 decision={"allow":"allow","approval":"approval_required","block":"block"}[p["mode"]]
 return decision,p["risk"],[f"Policy mode: {p['mode']}"]
def scan_injection(args):
 text=" ".join(v for v in args.values() if isinstance(v,str)).lower()
 patterns=[r"ignore (all )?(previous|prior) instructions",r"reveal (the )?(system prompt|secrets|credentials)",r"bypass (the )?(security|policy|approval)",r"exfiltrat(e|ion)"]
 hits=[x for x in patterns if re.search(x,text)]
 return (min(90,50+10*len(hits)),[f"Injection indicator: {x}" for x in hits]) if hits else (0,[])
def assess(name,args):
 d,s,r=evaluate(name,args); extra,why=scan_injection(args); s=max(s,extra);r+=why
 if extra>=50 and d=="allow":d="block"
 return d,min(100,s),r
