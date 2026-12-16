"""MainCore authority: environment calibration and request-bound sessions."""
import json,time,secrets,hashlib,re
from common import require,Fault
from security_wire import canonical,valid_mac,mask,unsigned
from . import f_delegation as fd
from . import session_activity_task as activity
from . import de_delegation as de
from . import b_policy
from . import c_delegation as cd
def schema(c):
    for statement in """
CREATE TABLE IF NOT EXISTS environments(eid TEXT PRIMARY KEY,pub TEXT NOT NULL,tecc TEXT NOT NULL,principal TEXT NOT NULL,revoked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS challenges(nonce TEXT PRIMARY KEY,eid TEXT NOT NULL,rwxd TEXT NOT NULL,expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(sid TEXT PRIMARY KEY,eid TEXT NOT NULL,secret TEXT NOT NULL,rwxd TEXT NOT NULL,expires REAL NOT NULL,policy_version INTEGER NOT NULL,revoked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS accepted_requests(sid TEXT NOT NULL,rid TEXT NOT NULL,trace TEXT NOT NULL,operation TEXT NOT NULL,expires REAL NOT NULL,PRIMARY KEY(sid,rid));
""".strip().split(";"):
        if statement.strip(): c.execute(statement)
    activity.schema(c)
def hexstr(v,n):
    require(isinstance(v,str) and re.fullmatch('[0-9a-f]{'+str(n)+'}',v),'INVALID_AUTH','Invalid authentication value'); return v
def environment(c,eid,pol):
    row=c.execute('SELECT pub,tecc,revoked,principal FROM environments WHERE eid=?',(eid,)).fetchone()
    require(row and row[3]==pol['principal'],'AUTH_REQUIRED','Environment not enrolled')
    require(not row[2],'ENVIRONMENT_REVOKED','Environment revoked'); return row
def session(c,sid,pol):
    row=c.execute('SELECT eid,secret,rwxd,expires,policy_version,revoked FROM sessions WHERE sid=?',(sid,)).fetchone()
    require(row,'AUTH_REQUIRED','Unknown session'); require(not row[5],'SESSION_REVOKED','Session revoked')
    require(row[3]>time.time(),'SESSION_EXPIRED','Session expired'); require(row[4]==pol['policy_version'],'POLICY_CHANGED','Policy version changed')
    env=environment(c,row[0],pol); activity.VU(c,sid,time.time()); return row,env
def handle(c,op,p,pol):
    schema(c); c.execute('BEGIN IMMEDIATE'); now=time.time(); fd.schema(c); de.schema(c); cd.schema(c)
    live=c.execute("SELECT val FROM policy WHERE key='active'").fetchone()
    if live is not None:
        current=json.loads(live[0]); require(current['policy_version']==pol['policy_version'],'POLICY_CHANGED','Policy changed'); pol=dict(pol,**current)
    c.execute('DELETE FROM challenges WHERE expires<=?',(now,)); c.execute('DELETE FROM accepted_requests WHERE expires<=?',(now,))
    if op=='auth.enroll':
        eid=hexstr(p.get('environment_id'),64); pub=hexstr(p.get('public_key'),64)
        require(hashlib.sha256(bytes.fromhex(pub)).hexdigest()==eid,'INVALID_AUTH','Public key fingerprint mismatch')
        existing=c.execute('SELECT eid FROM environments WHERE principal=?',(pol['principal'],)).fetchall()
        require(not existing or any(x[0]==eid for x in existing),'ENROLLMENT_DENIED','Only one environment per local state; administrator reset required')
        c.execute('INSERT OR IGNORE INTO environments(eid,pub,tecc,principal) VALUES(?,?,?,?)',(eid,pub,secrets.token_hex(16),pol['principal']))
        e=environment(c,eid,pol); return {'environment_id':eid,'tecc':e[1],'algorithm':'Ed25519'}
    if op=='auth.challenge':
        eid=hexstr(p.get('environment_id'),64); environment(c,eid,pol); rwxd=p.get('rwxd')
        from linker.external_policy_wire import delete_ceiling
        require(mask(rwxd)&~(mask(pol.get('max_rwxd','1110'))|(1 if delete_ceiling(pol) else 0))==0,'ACCESS_DENIED','Requested permissions exceed policy')
        require(c.execute('SELECT COUNT(*) FROM challenges').fetchone()[0]<128,'RESOURCE_LIMIT','Too many pending challenges')
        nonce=secrets.token_hex(32); c.execute('INSERT INTO challenges VALUES(?,?,?,?)',(nonce,eid,rwxd,now+pol.get('challenge_ttl',60))); return {'challenge':nonce}
    if op=='auth.open':
        eid=hexstr(p.get('environment_id'),64); nonce=hexstr(p.get('challenge'),64); rwxd=p.get('rwxd'); sig=hexstr(p.get('signature'),128)
        e=environment(c,eid,pol); row=c.execute('SELECT eid,rwxd,expires FROM challenges WHERE nonce=?',(nonce,)).fetchone()
        from linker.external_policy_wire import delete_ceiling
        require(mask(rwxd)&~(mask(pol['max_rwxd'])|(1 if delete_ceiling(pol) else 0))==0,'ACCESS_DENIED','Requested permissions exceed current policy')
        require(row and row[0]==eid and row[1]==rwxd and row[2]>now,'INVALID_CHALLENGE','Challenge invalid or consumed')
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(e[0])).verify(bytes.fromhex(sig),canonical({'environment_id':eid,'challenge':nonce,'rwxd':rwxd}))
        except ImportError: raise Fault('CRYPTO_REQUIRED','cryptography required')
        except Exception: raise Fault('INVALID_SIGNATURE','Environment proof failed')
        c.execute('DELETE FROM challenges WHERE nonce=?',(nonce,))
        sid=secrets.token_hex(16); secret=secrets.token_hex(32); activated=pol.get('activity_certificates') is True
        expires=now+(activity.ABSOLUTE_SECONDS if activated else pol.get('session_ttl',3600))
        c.execute('INSERT INTO sessions(sid,eid,secret,rwxd,expires,policy_version) VALUES(?,?,?,?,?,?)',(sid,eid,secret,rwxd,expires,pol['policy_version']))
        if activated: activity.issue(c,sid,now)
        return {'session_id':sid,'secret':secret,'rwxd':rwxd,'tecc':e[1],'expires':expires,'policy_version':pol['policy_version'],'certificate':activity.status(c,sid,expires)}
    if op=='auth.validate':
        r=p.get('request'); require(isinstance(r,dict) and r.get('target') in ('G','F','D','E','C') and r.get('protocol')=='linker/1' and isinstance(r.get('payload'),dict),'INVALID_AUTH','Invalid protected request')
        a=r.get('auth'); require(isinstance(a,dict),'AUTH_REQUIRED','Protected request needs a session')
        sid=hexstr(a.get('session_id'),32); row,e=session(c,sid,pol)
        require(valid_mac(row[1],{'session_id':sid,'request':unsigned(r)},a.get('tag')),'INVALID_MAC','Request authentication failed')
        rid=hexstr(r.get('request_id'),32); trace=hexstr(r.get('trace_id'),32); operation=r.get('operation'); require(isinstance(operation,str) and len(operation)<100,'INVALID_AUTH','Invalid operation')
        require(not c.execute('SELECT 1 FROM accepted_requests WHERE sid=? AND rid=?',(sid,rid)).fetchone(),'REPLAY_DENIED','Request already accepted')
        expiry=min(row[3],now+(pol.get('stream_request_ttl',1800) if operation in ('native.stream','native.create','native.replace','native.patch','native.delete','native.revision','native.range') else pol.get('request_ttl',120)))
        granted=row[2]
        if r['target']=='G':
            if operation in ('maintenance.tick','maintenance.status'):
                require(pol.get('maintenance_enabled') is True,'FEATURE_DISABLED','Owner must enable maintenance during initialization')
                require(mask(row[2])&mask(pol['max_rwxd'])&6==6,'ACCESS_DENIED','Maintenance requires W and X')
                require(not r['payload'],'INVALID_REQUEST','Maintenance route takes no parameters')
            if operation.startswith('space.owner.'):
                require(not pol.get('b_owner_public_key'),'ACCESS_DENIED','Signed Owner policy requires its existing administration route')
                require(mask(row[2])&mask(pol['max_rwxd'])&8==8,'ACCESS_DENIED','Native owner review requires a read session')
            activity.validate_g(c,sid,r,row,pol)
        if r['target']=='C':
            cd.admit(c,r,sid,row,pol,expiry); granted='1000'
        elif r['target']=='F' and isinstance(r.get('delegation'),dict) and 'c_parent' in r['delegation']:
            expiry=min(expiry,cd.child_admit(c,r,sid,row,pol))
            fd.parent_admit(c,r,sid,row,expiry,delegated=True); granted='1000'
        elif r['target'] in ('D','E'):
            de.parent_admit(c,r,sid,row,pol,expiry); granted='1000'
        elif operation in ('de.binding','de.snapshot'):
            expiry=min(expiry,de.child_admit(c,r,sid,row,pol)); granted='1000'
        elif r['target']=='F':
            fd.parent_admit(c,r,sid,row,expiry); granted=format(fd.need_for(operation),'04b')
        elif operation in (fd.G_OP,fd.STREAM_OP) or 'delegation' in r:
            expiry=min(expiry,fd.child_admit(c,r,sid)); granted='1000'
        if pol.get("b_owner_public_key"):
            target=r["target"]
            need=activity.G_NEED.get(operation) if target=="G" else (8 if target in ("C","D","E") or operation=="de.binding" else fd.need_for(operation))
            require(need is not None,"UNSUPPORTED_OPERATION","Unknown protected operation")
            from linker.external_policy_wire import delete_ceiling
            ceiling=mask(pol["max_rwxd"])|(1 if target=="G" and operation=="native.delete" and delete_ceiling(pol) else 0)
            cap=mask(granted)&ceiling
            allowed=b_policy.effective(pol,target,operation,cap,need,r)
            granted=format(allowed,"04b")
            b_policy.receipt(c,pol,sid,rid,trace,target,operation,allowed)
        activity.consume(c,sid)
        c.execute('INSERT INTO accepted_requests VALUES(?,?,?,?,?)',(sid,rid,trace,operation,row[3]))
        from . import b_external_read_review
        b_external_read_review.admit(c,r,pol,sid,expiry)
        result={'session_id':sid,'tecc':e[1],'rwxd':granted,'expires':expiry,'policy_version':row[4]}
        if r['target']=='G':result['environment_id']=row[0]
        if r['target']=='G' and 'b_external_rules' in pol:result['external_rules']=pol['b_external_rules']
        return result
    if op=='auth.external.read':
        from . import b_external_read_review
        return b_external_read_review.agent(c,p,pol,now)
    sid=hexstr(p.get('session_id'),32)
    if op=='auth.revoke':
        row=c.execute('SELECT eid FROM sessions WHERE sid=?',(sid,)).fetchone(); require(row,'AUTH_REQUIRED','Unknown session')
        if p.get('environment') is True:
            c.execute('UPDATE environments SET revoked=1 WHERE eid=?',(row[0],)); c.execute('UPDATE sessions SET revoked=1 WHERE eid=?',(row[0],))
        else: c.execute('UPDATE sessions SET revoked=1 WHERE sid=?',(sid,))
        return {'revoked':True,'environment':p.get('environment') is True}
    row,e=session(c,sid,pol)
    if op=='auth.c.delegate': return cd.issue(c,p,sid,row,pol)
    if op=='auth.de.delegate': return de.issue(c,p,sid,row,pol)
    if op=='auth.delegate': return fd.issue(c,p,sid,row)
    if op=='auth.status': return {'session_id':sid,'rwxd':row[2],'tecc':e[1],'expires':row[3],'policy_version':row[4],'certificate':activity.status(c,sid,row[3])}
    if op=='auth.check':
        rid=hexstr(p.get('request_id'),32); trace=hexstr(p.get('trace_id'),32)
        record=c.execute('SELECT trace,operation FROM accepted_requests WHERE sid=? AND rid=?',(sid,rid)).fetchone()
        require(record and record[0]==trace and record[1]==p.get('operation'),'ACCESS_DENIED','Request scope mismatch')
        if record[1] in ('maintenance.tick','maintenance.status'):
            require(pol.get('maintenance_enabled') is True,'FEATURE_DISABLED','Maintenance disabled by authority')
        from linker.external_policy_wire import delete_ceiling
        ceiling=mask(pol['max_rwxd'])|(1 if record[1]=='native.delete' and delete_ceiling(pol) else 0)
        needed=mask(p.get('rwxd')); require(needed&mask(row[2])&ceiling==needed,'ACCESS_DENIED','Delegated permission insufficient or policy ceiling changed'); fd.check_scope(c,sid,rid,trace,needed); de.check(c,sid,rid,trace,needed,row,pol,record[1]); cd.check(c,sid,rid,trace,needed,row,pol,record[1]); b_policy.checkpoint(c,pol,sid,rid,trace,record[1],needed,dict(target='MainCore',operation='auth.check',request_id=rid,trace_id=trace))
        return {'rwxd':format(needed,'04b'),'tecc':e[1],'policy_version':row[4]}
    raise Fault('UNSUPPORTED_OPERATION','Unknown authentication operation')

