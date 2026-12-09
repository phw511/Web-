import hashlib, json
from datetime import datetime,timedelta,timezone
from webvuln.contracts.agent import DecisionAgent
from webvuln.agent.llm_agent import LLMAgent
from webvuln.agent.rule_agent import RuleAgent
from webvuln.models.schemas import AttackDecision, uid
def canon(x): return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":"))
def cache_key(c,registry,model,context=None):
    wl=[{"name":f.meta.name,"vuln_type":f.meta.vuln_type.value,"risk_level":f.meta.risk_level.value,"reversible":f.meta.reversible,"side_effects":f.meta.side_effects,"expected_signal":f.meta.expected_signal} for f in sorted(registry.all(),key=lambda f:f.meta.name)]
    return hashlib.sha256(canon({"candidate":c.model_dump(mode="json"),"whitelist":wl,"model":model,"evidence":context.to_dict() if context is not None else {}}).encode()).hexdigest()
class SQLiteDecisionCache:
    def __init__(self,db,ttl=3600): self.db=db; self.ttl=ttl
    def get(self,k):
        r=self.db.one("SELECT response_json,created_at FROM decision_cache WHERE cache_key=?",(k,))
        if not r: return None
        if datetime.now(timezone.utc)-datetime.fromisoformat(r["created_at"])>timedelta(seconds=self.ttl): self.db.execute("DELETE FROM decision_cache WHERE cache_key=?",(k,)); return None
        self.db.execute("UPDATE decision_cache SET hits=hits+1 WHERE cache_key=?",(k,)); return json.loads(r["response_json"])
    def put(self,k,d): self.db.execute("INSERT OR REPLACE INTO decision_cache(cache_key,response_json,created_at,hits) VALUES(?,?,?,0)",(k,json.dumps(d.model_dump(mode="json"),ensure_ascii=False),datetime.now(timezone.utc).isoformat()))
class ResilientLLMAgent(DecisionAgent):
    decision_source="llm"
    def __init__(self,llm,db,model,ttl=3600): self.agent=LLMAgent(llm); self.cache=SQLiteDecisionCache(db,ttl); self.model=model; self.rule=RuleAgent()
    def decide(self,c,registry,context=None):
        k=cache_key(c,registry,self.model,context); hit=self.cache.get(k)
        if hit is not None: return AttackDecision(**{**hit,"id":uid("dec"),"cache_hit":True})
        try: d=self.agent.decide(c,registry,context)
        except Exception: return self.rule.decide(c,registry,context)
        self.cache.put(k,d); return d
