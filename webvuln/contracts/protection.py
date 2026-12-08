from abc import ABC, abstractmethod
class EvidenceProtectionError(Exception): pass
class EvidenceProtector(ABC):
    @property
    @abstractmethod
    def enabled(self): ...
    @abstractmethod
    def encrypt_payload(self, payload: dict) -> dict: ...
    @abstractmethod
    def decrypt_payload(self, *, payload_ciphertext, payload_nonce, wrapped_key, wrapped_key_nonce, encryption_key_id) -> dict: ...
