"""Remote access adapters; optional drivers, explicit allowed hosts."""
import os,ssl,urllib.request,urllib.parse
from common import Fault,require
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): raise Fault('REDIRECT_DENIED','Redirects require a separate authorized mount')
def url(c,s):
    u=urllib.parse.urlsplit(s); require(u.scheme=='https' and u.hostname and not u.username and not u.password and not u.query and not u.fragment,'INVALID_SOURCE','HTTPS URL without credentials, query or fragment required'); require(u.hostname.lower() in c.policy['hosts'],'ACCESS_DENIED','Host not authorized'); return s
def http(c,s,method='HEAD',headers=None):
    url(c,s); opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try: return opener.open(urllib.request.Request(s,headers=headers or {},method=method),timeout=c.policy['timeout'])
    except Fault: raise
    except Exception: raise Fault('CONNECTION_FAILED','HTTPS request failed')
def s3_client(c,s):
    url(c,s['endpoint'])
    try: import boto3; from botocore.config import Config
    except ImportError: raise Fault('ADAPTER_REQUIRED','Install optional boto3 dependency')
    key=os.environ.get(s['auth_ref']+'_ACCESS_KEY'); secret=os.environ.get(s['auth_ref']+'_SECRET_KEY'); token=os.environ.get(s['auth_ref']+'_SESSION_TOKEN'); require(key and secret,'AUTH_REQUIRED','Set credential environment variables')
    return boto3.client('s3',endpoint_url=s['endpoint'],region_name=s.get('region','us-east-1'),aws_access_key_id=key,aws_secret_access_key=secret,aws_session_token=token,config=Config(connect_timeout=c.policy['timeout'],read_timeout=c.policy['timeout'],retries={'total_max_attempts':1},proxies={},s3={'addressing_style':'path'}))
def s3_parts(s):
    u=urllib.parse.urlsplit(s['source']); require(u.scheme=='s3' and u.netloc and not u.query and not u.fragment and not u.username,'INVALID_SOURCE','Invalid S3 URL'); return u.netloc,u.path.lstrip('/')
def pg(c,s):
    u=urllib.parse.urlsplit(s['source']); require(u.scheme=='postgresql' and u.hostname and not u.username and not u.password and not u.query and not u.fragment,'INVALID_SOURCE','PostgreSQL URL without credentials required'); require(u.hostname.lower() in c.policy['hosts'],'ACCESS_DENIED','Host not authorized')
    try: import psycopg
    except ImportError: raise Fault('ADAPTER_REQUIRED','Install optional psycopg dependency')
    ref=s['auth_ref']; user=os.environ.get(ref+'_USER'); pwd=os.environ.get(ref+'_PASSWORD'); require(user and pwd,'AUTH_REQUIRED','Set database credential environment variables')
    try: return psycopg.connect(host=u.hostname,port=u.port or 5432,dbname=u.path.lstrip('/'),user=user,password=pwd,sslmode='verify-full',connect_timeout=c.policy['timeout'],options='-c default_transaction_read_only=on -c statement_timeout=5000')
    except Exception: raise Fault('CONNECTION_FAILED','PostgreSQL connection failed')
def probe(c,s):
    a=s['adapter']; src=s['source']
    if a=='https':
        with http(c,src) as r: return {'kind':'object','size':r.headers.get('Content-Length'),'revision':r.headers.get('ETag')}
    if a=='s3':
        b,k=s3_parts(s); cli=s3_client(c,s)
        try:
            if k and not k.endswith('/'):
                r=cli.head_object(Bucket=b,Key=k); return {'kind':'object','size':r['ContentLength'],'revision':r.get('ETag')}
            cli.list_objects_v2(Bucket=b,Prefix=k,MaxKeys=1); return {'kind':'prefix'}
        except Exception: raise Fault('CONNECTION_FAILED','S3 probe failed')
        finally: cli.close()
    if a=='postgresql':
        with pg(c,s) as db: db.execute('SELECT 1').fetchone()
        return {'kind':'database'}
    raise Fault('ADAPTER_REQUIRED','No adapter for this source')
def listing(c,s):
    a=s['adapter']; n=c.policy['max_list']
    if a=='s3':
        b,k=s3_parts(s); cli=s3_client(c,s)
        try: return [x['Key'] for x in cli.list_objects_v2(Bucket=b,Prefix=k,MaxKeys=n).get('Contents',[])] if s['info']['kind']=='prefix' else [k]
        finally: cli.close()
    if a=='postgresql':
        with pg(c,s) as db: return [list(x) for x in db.execute("SELECT table_schema,table_name FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema') ORDER BY 1,2 LIMIT %s",(n,))]
    return [s['source']]
def read(c,s,name,off,size):
    a=s['adapter']
    if a=='https':
        require(not name,'INVALID_RESOURCE','Single object mount')
        with http(c,s['source'],'GET',{'Range':f'bytes={off}-{off+size-1}','Accept-Encoding':'identity'}) as r:
            require(r.status==206 or (r.status==200 and off==0),'UNSUPPORTED_OPERATION','Source does not honor byte ranges')
            if r.status==206: require(r.headers.get('Content-Range','').startswith(f'bytes {off}-'),'INVALID_RESPONSE','Unexpected range response')
            return r.read(size)
    if a=='s3':
        b,k=s3_parts(s); cli=s3_client(c,s)
        try:
            if s['info']['kind']=='prefix': require(isinstance(name,str) and name.startswith(k) and name,'ACCESS_DENIED','Object outside mounted prefix'); k=name
            else: require(not name,'INVALID_RESOURCE','Single object mount')
            body=cli.get_object(Bucket=b,Key=k,Range=f'bytes={off}-{off+size-1}')['Body']
            try: return body.read(size)
            finally: body.close()
        finally: cli.close()
    raise Fault('UNSUPPORTED_OPERATION','Database byte range read is not supported; list tables instead')
