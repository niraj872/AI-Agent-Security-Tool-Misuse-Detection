import json,secrets
from datetime import datetime,timezone
from fastapi import FastAPI,Header,HTTPException,Depends
from pydantic import BaseModel,Field,ConfigDict
from sqlalchemy import create_engine,String,Integer,Text,DateTime
from sqlalchemy.orm import DeclarativeBase,Mapped,mapped_column,sessionmaker
from app.core import settings
from app.security import assess
connect_args={"check_same_thread":False} if settings.database_url.startswith("sqlite") else {}
engine=create_engine(settings.database_url,connect_args=connect_args,pool_pre_ping=True)
Session=sessionmaker(bind=engine,autoflush=False)
class Base(DeclarativeBase):pass
class Event(Base):
 __tablename__="audit_events"
 id:Mapped[int]=mapped_column(Integer,primary_key=True)
 created_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
 agent_id:Mapped[str]=mapped_column(String(100))
 tool_name:Mapped[str]=mapped_column(String(80))
 decision:Mapped[str]=mapped_column(String(30))
 risk_score:Mapped[int]=mapped_column(Integer)
 reasons:Mapped[str]=mapped_column(Text)
 arguments:Mapped[str]=mapped_column(Text)
Base.metadata.create_all(bind=engine)

class Call(BaseModel):
 model_config=ConfigDict(extra="forbid")
 tool_name:str=Field(min_length=1,max_length=80,pattern=r"^[\w.-]+$")
 arguments:dict=Field(default_factory=dict)
 agent_id:str=Field(default="demo-agent",max_length=100)
class Review(BaseModel):
 approved:bool
 reviewer:str=Field(min_length=1,max_length=100)
 comment:str=Field(default="",max_length=500)
app=FastAPI(title="AI Agent Security & Tool Misuse Detection",version="1.0.0",description="Policy-enforced AI agent tool gateway demo")
@app.on_event("startup")
def startup():Base.metadata.create_all(engine)
def auth(x_api_key:str|None=Header(default=None)):
 if not x_api_key or not secrets.compare_digest(x_api_key,settings.api_key):raise HTTPException(401,"Invalid or missing API key")
def record(db,call,d,s,r):
 e=Event(agent_id=call.agent_id,tool_name=call.tool_name,decision=d,risk_score=s,reasons=json.dumps(r),arguments=json.dumps(call.arguments,default=str));db.add(e);db.commit();db.refresh(e);return e.id
@app.get("/api/v1/health")
def health():return {"status":"ok","service":settings.app_name}
@app.post("/api/v1/evaluate",dependencies=[Depends(auth)])
def evaluate(call:Call):
 d,s,r=assess(call.tool_name,call.arguments);db=Session()
 try:i=record(db,call,d,s,r)
 finally:db.close()
 return {"decision":d,"risk_score":s,"reasons":r,"audit_id":i}
def run_tool(name,args):
 if name=="search_docs":
  docs=[{"id":"doc-1","title":"Security policy","text":"Sensitive actions require approval."},{"id":"doc-2","title":"Agent guidance","text":"Use least privilege and audit tool calls."}]
  return {"results":[x for x in docs if args["query"].lower() in (x["title"]+" "+x["text"]).lower()][:args.get("limit",5)]}
 if name=="read_profile":return {"user_id":args["user_id"],"display_name":"Demo User","classification":"synthetic"}
 raise ValueError("No executor registered")
@app.post("/api/v1/execute",dependencies=[Depends(auth)])
def execute(call:Call):
 d,s,r=assess(call.tool_name,call.arguments);result=None
 if d=="allow":
  try:result=run_tool(call.tool_name,call.arguments)
  except (KeyError,TypeError,ValueError) as e:d,s,r="block",90,r+[f"Execution rejected: {e}"]
 db=Session()
 try:i=record(db,call,d,s,r)
 finally:db.close()
 return {"executed":d=="allow","decision":d,"risk_score":s,"reasons":r,"result":result,"audit_id":i}
@app.post("/api/v1/approvals/{event_id}",dependencies=[Depends(auth)])
def approval(event_id:int,review:Review):
 db=Session()
 try:
  e=db.get(Event,event_id)
  if not e:raise HTTPException(404,"Audit event not found")
  if e.decision!="approval_required":raise HTTPException(409,"Event is not awaiting approval")
  e.decision="approved_recorded" if review.approved else "rejected";db.commit()
  return {"audit_id":event_id,"status":e.decision,"reviewer":review.reviewer,"execution_performed":False}
 finally:db.close()
@app.get("/api/v1/audit",dependencies=[Depends(auth)])
def audit(limit:int=50):
 if not 1<=limit<=200:raise HTTPException(422,"limit must be 1..200")
 db=Session()
 try:return [{"id":e.id,"created_at":e.created_at.isoformat(),"agent_id":e.agent_id,"tool_name":e.tool_name,"decision":e.decision,"risk_score":e.risk_score,"reasons":json.loads(e.reasons)} for e in db.query(Event).order_by(Event.id.desc()).limit(limit).all()]
 finally:db.close()
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5173",
        "http://localhost:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
