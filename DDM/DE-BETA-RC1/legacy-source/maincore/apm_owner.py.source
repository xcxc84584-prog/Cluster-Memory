"""Internal MainCore Owner verifier. No Agent dispatch or provisioning route."""
import time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from common import require
from linker.apm_owner_wire import DOMAIN,validate,GAP_DOMAIN,validate_gap
from security_wire import canonical

def verify_owner(body,signature,authority,clock=time.time):
    validate(body,signature)
    _verify(body,signature,authority,clock,DOMAIN)

def verify_gap(body,signature,authority,clock=time.time):
    validate_gap(body,signature)
    _verify(body,signature,authority,clock,GAP_DOMAIN)

def _verify(body,signature,authority,clock,domain):
    require(authority is not None,"NOT_INITIALIZED","Owner authority unavailable")
    deployment,epoch,key,active=authority
    require(active==1 and body["deployment"]==deployment
            and int(body["key_epoch"])==epoch,"ACCESS_DENIED","Owner authority changed")
    require(type(key) is bytes and len(key)==32,"INVALID_CONFIG","Owner public key")
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(bytes.fromhex(signature),domain+canonical(body))
    except (InvalidSignature,ValueError):
        require(False,"INVALID_SIGNATURE","Owner approval signature")
    require(body["issued"]<=clock()<body["expires"],"PERMIT_EXPIRED","Owner approval expired")
