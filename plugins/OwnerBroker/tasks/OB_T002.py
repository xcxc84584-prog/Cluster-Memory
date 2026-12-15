"""Trusted local Owner read-review host task. No automatic approval, no listener."""
import hashlib
from common import require
from security_wire import canonical
from linker.external_read_review_wire import SCHEMA,owner_body
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class ReadReview:
    def __init__(self,reader,key):
        require(isinstance(key,Ed25519PrivateKey),"INVALID_ARGUMENT","Owner signing key required")
        self.reader=reader;self.key=key;self.descriptor=None;self.rows={}
    def VU(self):
        d=self.reader("B","ui.descriptor",{})
        require(d["enabled"] and d["owner_key_fingerprint"]==hashlib.sha256(self.key.public_key().public_bytes_raw()).hexdigest(),
                "ACCESS_DENIED","Signer is not the provisioned Owner")
        return d
    def CP(self,action,d,**fields):
        body=dict(contract=SCHEMA,action=action,state_id=d["state_id"],expected_policy_version=d["policy_version"],**fields)
        signed=dict(body,signature=self.key.sign(canonical(body)).hex())
        owner_body(signed,action)
        return signed
    def list(self):
        self.rows={};self.descriptor=self.VU()
        result=self.reader("B","read-review.list",self.CP("list",self.descriptor))
        self.rows={x["review_id"]:x["digest"] for x in result["reviews"]}
        return result["reviews"]
    def AE(self,review_id,digest,decision,confirm):
        require(self.rows.pop(review_id,None)==digest and self.descriptor is not None,
                "ACCESS_DENIED","Select an exact loaded review")
        require(decision in ("approve","deny") and callable(confirm) and confirm() is True,
                "ACCESS_DENIED","Owner did not explicitly confirm the decision")
        d=self.VU()
        require(d["state_id"]==self.descriptor["state_id"] and d["policy_version"]==self.descriptor["policy_version"],
                "POLICY_CHANGED","Refresh review after policy change")
        return self.reader("B","read-review.decide",self.CP("decide",d,review_id=review_id,digest=digest,decision=decision))
