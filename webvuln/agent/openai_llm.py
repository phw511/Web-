import json, urllib.error, urllib.request
class LLMProviderError(Exception): pass
class OpenAICompatibleLLM:
    def __init__(self,base_url,api_key,model,timeout_seconds=30,max_retries=1):
        if not api_key: raise LLMProviderError("未配置 LLM API Key")
        self.base_url=base_url.rstrip("/"); self.api_key=api_key; self.model=model; self.timeout=timeout_seconds; self.max_retries=max(0,max_retries)
    def complete(self,prompt):
        data=json.dumps({"model":self.model,"messages":[{"role":"user","content":prompt}],"temperature":0}).encode()
        req=urllib.request.Request(self.base_url+"/chat/completions",data=data,headers={"Content-Type":"application/json","Authorization":"Bearer "+self.api_key},method="POST")
        last=None
        for i in range(self.max_retries+1):
            try:
                with urllib.request.urlopen(req,timeout=self.timeout) as r: out=json.loads(r.read().decode())
                return out["choices"][0]["message"]["content"]
            except (urllib.error.URLError,TimeoutError,OSError,KeyError,IndexError,json.JSONDecodeError) as ex: last=ex
        raise LLMProviderError(f"LLM 请求失败（{type(last).__name__}）") from last
