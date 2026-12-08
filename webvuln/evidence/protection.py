import base64, json, os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from webvuln.config import Settings
from webvuln.contracts.protection import EvidenceProtectionError, EvidenceProtector

def e(x): return base64.urlsafe_b64encode(x).decode()
def d(x):
    try: return base64.urlsafe_b64decode(x.encode())
    except Exception as ex: raise EvidenceProtectionError("证据加密字段不是合法 base64") from ex

class EnvelopeEvidenceProtector(EvidenceProtector):
    def __init__(self, keys, active):
        self._enabled=bool(keys and active); self._keys=dict(keys or {}); self._active=active or ""
        if self._enabled:
            if active not in keys: raise EvidenceProtectionError("活动证据密钥不存在")
            for k,v in keys.items():
                if len(v)!=32: raise EvidenceProtectionError(f"证据主密钥 {k} 必须是 32 字节")
    @classmethod
    def from_settings(cls,s):
        if not s.evidence_master_keys_json: return cls({}, "")
        try:
            raw=json.loads(s.evidence_master_keys_json); keys={str(k):d(str(v)) for k,v in raw.items()}
            return cls(keys,s.evidence_active_key_id)
        except EvidenceProtectionError: raise
        except Exception as ex: raise EvidenceProtectionError("WEBVULN_EVIDENCE_MASTER_KEYS 必须是 {key_id: base64} JSON") from ex
    @property
    def enabled(self): return self._enabled
    @property
    def active_key_id(self): return self._active
    def encrypt_payload(self,payload):
        if not self.enabled: return {}
        dk=AESGCM.generate_key(bit_length=256); pn=os.urandom(12); wn=os.urandom(12)
        plain=json.dumps(payload,ensure_ascii=False,sort_keys=True).encode(); ct=AESGCM(dk).encrypt(pn,plain,None); wrapped=AESGCM(self._keys[self._active]).encrypt(wn,dk,None)
        return {"payload_ciphertext":e(ct),"payload_nonce":e(pn),"wrapped_key":e(wrapped),"wrapped_key_nonce":e(wn),"encryption_key_id":self._active}
    def decrypt_payload(self,*,payload_ciphertext,payload_nonce,wrapped_key,wrapped_key_nonce,encryption_key_id):
        if not self.enabled: raise EvidenceProtectionError("证据已加密但未配置主密钥")
        if encryption_key_id not in self._keys: raise EvidenceProtectionError(f"缺少证据主密钥 {encryption_key_id}")
        try:
            dk=AESGCM(self._keys[encryption_key_id]).decrypt(d(wrapped_key_nonce),d(wrapped_key),None); plain=AESGCM(dk).decrypt(d(payload_nonce),d(payload_ciphertext),None)
            out=json.loads(plain.decode())
            if not isinstance(out,dict): raise ValueError
            return out
        except (InvalidTag,ValueError,KeyError,UnicodeDecodeError) as ex: raise EvidenceProtectionError("证据载荷解密失败") from ex
