import os, sqlite3, secrets, hashlib, hmac, html, time, io, smtplib, ssl, re
from email.message import EmailMessage
from urllib.parse import urlencode
from urllib.request import Request as URLRequest, urlopen
import json
import logging
from contextlib import contextmanager
from threading import Lock
from pathlib import Path
from urllib.parse import parse_qs
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, Response
import fitz
from PIL import Image, ImageDraw
ROOT=Path(__file__).resolve().parent
DB=Path(os.getenv('READER_DB',str(ROOT/'reader.sqlite3')))
DB.parent.mkdir(parents=True,exist_ok=True)
BOOK=Path(os.getenv('BOOK_PATH',str(ROOT/'private'/'book.pdf')))
SECURE=os.getenv('COOKIE_SECURE','1')=='1'
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
DATABASE_URL=os.getenv('DATABASE_URL')
if os.getenv('RENDER')=='true' and not DATABASE_URL:
    raise RuntimeError('DATABASE_URL is required on Render')
if DATABASE_URL:
    import psycopg
    IntegrityError=(sqlite3.IntegrityError, psycopg.IntegrityError)
else:
    IntegrityError=(sqlite3.IntegrityError,)
_SCHEMA=(
    'CREATE TABLE IF NOT EXISTS users(email TEXT PRIMARY KEY, salt TEXT, digest TEXT)',
    'CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, email TEXT, expires BIGINT)',
    'CREATE TABLE IF NOT EXISTS verified(email TEXT PRIMARY KEY)',
    'CREATE TABLE IF NOT EXISTS mail_tokens(token TEXT PRIMARY KEY, email TEXT, purpose TEXT, expires BIGINT)',
    'CREATE TABLE IF NOT EXISTS rate_limits(key TEXT PRIMARY KEY, start BIGINT, count INTEGER)',
)
_schema_lock=Lock()
_schema_ready=False

class PostgresConnection:
    def __init__(self, conn):
        self.conn=conn
    def execute(self, sql, params=()):
        if sql=='BEGIN IMMEDIATE':
            return self.conn.execute('SELECT pg_advisory_xact_lock(72026001)')
        if sql=='INSERT OR IGNORE INTO verified VALUES(?)':
            sql='INSERT INTO verified VALUES(?) ON CONFLICT(email) DO NOTHING'
        return self.conn.execute(sql.replace('?', '%s'), tuple(params))

@contextmanager
def connect():
    global _schema_ready
    raw=psycopg.connect(DATABASE_URL, connect_timeout=15) if DATABASE_URL else sqlite3.connect(DB,timeout=10)
    c=PostgresConnection(raw) if DATABASE_URL else raw
    try:
        with _schema_lock:
            if not _schema_ready or not DATABASE_URL:
                if DATABASE_URL:
                    raw.execute('SELECT pg_advisory_xact_lock(72026002)')
                for statement in _SCHEMA:
                    c.execute(statement)
                raw.commit()
                _schema_ready=True
        yield c
        raw.commit()
    except BaseException:
        raw.rollback()
        raise
    finally:
        raw.close()
def digest(p,s): return hashlib.scrypt(p.encode(),salt=bytes.fromhex(s),n=16384,r=8,p=1).hex()
def token_hash(t): return hashlib.sha256(t.encode()).hexdigest()
def user(r):
    t=r.cookies.get('session','')
    with connect() as c: row=c.execute('SELECT email FROM sessions WHERE token=? AND expires>?',(token_hash(t),int(time.time()))).fetchone()
    return row[0] if row else None
@app.middleware('http')
async def headers(r,call_next):
    resp=await call_next(r); resp.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"}); return resp
def page(body):
    return HTMLResponse('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AI Engineering &amp; Machine Learning</title><style>body{font:16px system-ui;background:#f0f4f5;color:#10243c;max-width:960px;margin:30px auto;padding:16px}main{background:white;padding:24px;border-radius:12px}a{color:#236570}input,button{padding:12px;margin:8px 0;max-width:95%}img{width:100%;height:auto}nav{display:flex;justify-content:space-between;align-items:center}small{color:#52616a}</style><main>'+body+'</main></html>')
def form(kind,csrf,msg=''):
    notice=f'<p role="status" style="padding:14px;border:2px solid #236570;border-radius:8px;font-weight:bold">{html.escape(msg)}</p>' if msg else ''
    return page(f'<h1>AI Engineering &amp; Machine Learning</h1><p>Independent Learning Edition · Tamás Németh</p>{notice}<form method="post" action="/{kind}"><input type="hidden" name="csrf" value="{csrf}"><label>Email<br><input name="email" type="email" required maxlength="254"></label><br><label>Password (at least 12 characters)<br><input name="password" type="password" required minlength="12" maxlength="128"></label><br><button>{kind.title()}</button></form><p><a href="/login">Sign in</a> · <a href="/register">Register</a></p><small>Free preview. Confirm your email before signing in. <a href="/forgot">Forgot password?</a> · <a href="/resend">Resend verification</a> · <a href="/privacy">Privacy</a></small>')
def form_response(kind,msg=''):
    t=secrets.token_urlsafe(32); resp=form(kind,t,msg); resp.set_cookie('csrf',t,httponly=True,secure=SECURE,samesite='strict',max_age=1800); return resp
async def fields(r):
    if r.headers.get('content-type','').split(';')[0]!='application/x-www-form-urlencoded': raise HTTPException(415)
    raw=bytearray()
    async for chunk in r.stream():
        raw.extend(chunk)
        if len(raw)>4096: raise HTTPException(413)
    if len(raw)>4096: raise HTTPException(413)
    try: d={k:v[0] for k,v in parse_qs(raw.decode(),max_num_fields=5).items()}
    except (ValueError,UnicodeError): raise HTTPException(400)
    csrf=d.get('csrf',''); cookie=r.cookies.get('csrf','')
    if not cookie or not hmac.compare_digest(csrf,cookie): raise HTTPException(403)
    return d
@app.get('/')
def home(r:Request): return RedirectResponse('/read/1' if user(r) else '/login',303)
@app.get('/login')
def login_form(): return form_response('login')
@app.get('/register')
def register_form(): return form_response('register')
# Persistent rate limits for a single service. Configure trusted proxy/IP handling at ingress.
def throttle(r):
    now=int(time.time()); key=r.client.host if r.client else 'unknown'; key=token_hash(key)
    with connect() as c:
        c.execute('BEGIN IMMEDIATE')
        c.execute('DELETE FROM rate_limits WHERE start<?',(now-60,))
        row=c.execute('SELECT count FROM rate_limits WHERE key=?',(key,)).fetchone()
        if row and row[0]>=12: raise HTTPException(429,'Try again later')
        c.execute('INSERT INTO rate_limits VALUES(?,?,1) ON CONFLICT(key) DO UPDATE SET count=rate_limits.count+1',(key,now))
@app.post('/register')
async def register(r:Request):
    try:
        d=await fields(r)
        throttle(r)
    except HTTPException as exc:
        return form_response('register','Session expired. Please fill in the form again.' if exc.status_code==403 else 'Request could not be processed. Please try again later.')
    except Exception:
        logging.exception('Registration initialization failed')
        return form_response('register','Service temporarily unavailable. Please try again later.')
    email=d.get('email','').strip().lower(); pw=d.get('password','')
    if not (3<=len(email)<=254 and email.count('@')==1 and all(email.split('@')) and re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email) and 12<=len(pw)<=128): return form_response('register','Invalid email or password length.')
    salt=secrets.token_hex(16)
    try:
        with connect() as c: c.execute('INSERT INTO users VALUES(?,?,?)',(email,salt,digest(pw,salt)))
    except IntegrityError: return form_response('register','Registration unavailable. Try signing in or resend verification.')
    except Exception:
        logging.exception('Registration database operation failed')
        return form_response('register','Service temporarily unavailable. Please try again later.')
    try: issue_mail(email,'verify')
    except Exception as exc:
        logging.warning('Registration mail failed: %s status=%s', type(exc).__name__, getattr(exc,'code',None))
        return form_response('register','Account created. Delivery failed; use resend verification later.')
    return form_response('login','Registration successful. Check your email (including spam) to confirm your account before signing in.')
@app.post('/login')
async def login(r:Request):
    throttle(r); d=await fields(r); email=d.get('email','').strip().lower(); pw=d.get('password','')
    with connect() as c: row=c.execute('SELECT salt,digest FROM users WHERE email=?',(email,)).fetchone()
    if not 12<=len(pw)<=128: return form_response('login','Invalid credentials.')
    actual=digest(pw,row[0] if row else '00'*16)
    if not row or not hmac.compare_digest(actual,row[1]): return form_response('login','Invalid credentials.')
    with connect() as c:
        if not c.execute('SELECT 1 FROM verified WHERE email=?',(email,)).fetchone(): return form_response('login','Confirm your email first.')
    t=secrets.token_urlsafe(32)
    with connect() as c:
        c.execute('DELETE FROM sessions WHERE expires<=?',(int(time.time()),)); c.execute('INSERT INTO sessions VALUES(?,?,?)',(token_hash(t),email,int(time.time())+86400))
    resp=RedirectResponse('/read/1',303); resp.set_cookie('session',t,httponly=True,secure=SECURE,samesite='strict',max_age=86400); return resp
@app.get('/read/{n}')
def read(n:int,r:Request):
    if not user(r): return RedirectResponse('/login',303)
    if not 1<=n<=55: raise HTTPException(404)
    t=secrets.token_urlsafe(32)
    prev=f'<a href="/read/{n-1}">Previous</a>' if n>1 else '<span></span>'
    nxt=f'<a href="/read/{n+1}">Next</a>' if n<55 else '<span></span>'
    resp=page(f'<nav>{prev}<strong>Page {n} / 55</strong>{nxt}</nav><img src="/page/{n}" alt="Book page {n}"><form method="post" action="/logout"><input type="hidden" name="csrf" value="{t}"><button>Sign out</button></form><p><a href="/account">Account settings</a></p>'); resp.set_cookie('csrf',t,httponly=True,secure=SECURE,samesite='strict'); return resp
@app.get('/page/{n}')
def image(n:int,r:Request):
    email=user(r)
    if not email: raise HTTPException(401)
    if not 1<=n<=55: raise HTTPException(404)
    with fitz.open(BOOK) as doc: pix=doc[n-1].get_pixmap(matrix=fitz.Matrix(2,2),alpha=False)
    im=Image.frombytes('RGB',(pix.width,pix.height),pix.samples); d=ImageDraw.Draw(im); text='Licensed preview: '+email
    d.rectangle((0,im.height-26,im.width,im.height),fill=(240,244,245)); d.text((10,im.height-21),text[:115],fill=(45,65,78)); buf=io.BytesIO(); im.save(buf,format='PNG'); return Response(buf.getvalue(),media_type='image/png')
@app.post('/logout')
async def logout(r:Request):
    await fields(r)
    with connect() as c: c.execute('DELETE FROM sessions WHERE token=?',(token_hash(r.cookies.get('session','')),))
    resp=RedirectResponse('/login',303); resp.delete_cookie('session',secure=SECURE,httponly=True,samesite='strict'); return resp

# Verification and password reset tokens are single-use and stored only as hashes.
def send_mail(email, subject, url):
    if os.getenv('RESEND_API_KEY'):
        payload=json.dumps({'from':os.environ['SMTP_FROM'],'to':[email],'subject':subject,'text':'AI Engineering &amp; Machine Learning — '+subject+'\n\n'+url+'\n\nIf you did not request this, ignore this message.'}).encode()
        req=URLRequest('https://api.resend.com/emails',data=payload,headers={'Authorization':'Bearer '+os.environ['RESEND_API_KEY'],'Content-Type':'application/json','User-Agent':'QiskitReader/1.0'},method='POST')
        with urlopen(req,timeout=15) as resp:
            if resp.status not in (200,201): raise RuntimeError('Mail delivery failed')
        return
    msg=EmailMessage(); msg['From']=os.environ['SMTP_FROM']; msg['To']=email; msg['Subject']=subject
    msg.set_content('AI Engineering &amp; Machine Learning — '+subject+'\n\n'+url+'\n\nIf you did not request this, ignore this message.')
    ctx=ssl.create_default_context(); host=os.environ['SMTP_HOST']; port=int(os.getenv('SMTP_PORT','587'))
    client=smtplib.SMTP_SSL(host,port,context=ctx,timeout=15) if port==465 else smtplib.SMTP(host,port,timeout=15)
    with client as server:
        if port!=465: server.starttls(context=ctx)
        server.login(os.environ['SMTP_USER'],os.environ['SMTP_PASSWORD']); server.send_message(msg)

def issue_mail(email,purpose):
    base=os.environ['PUBLIC_BASE_URL'].rstrip('/')
    if SECURE and not base.startswith('https://'): raise ValueError('HTTPS required')
    token=secrets.token_urlsafe(32); now=int(time.time())
    with connect() as c:
        c.execute('DELETE FROM mail_tokens WHERE expires<=? OR (email=? AND purpose=?)',(now,email,purpose))
        c.execute('INSERT INTO mail_tokens VALUES(?,?,?,?)',(token_hash(token),email,purpose,now+(86400 if purpose=='verify' else 1800)))
    send_mail(email,'Confirm your email' if purpose=='verify' else 'Reset your password',base+'/'+purpose+'?'+urlencode({'token':token}))

def action_form(action,body):
    t=secrets.token_urlsafe(32)
    resp=page(f'<h1>AI Engineering &amp; Machine Learning</h1><form method="post" action="/{action}"><input type="hidden" name="csrf" value="{t}">{body}</form><p><a href="/">Return</a></p>')
    resp.set_cookie('csrf',t,httponly=True,secure=SECURE,samesite='strict',max_age=1800); return resp

@app.get('/verify')
def verify_form(token:str):
    return action_form('verify',f'<input type="hidden" name="token" value="{html.escape(token,quote=True)}"><button>Confirm email</button>')

@app.post('/verify')
async def verify(r:Request):
    d=await fields(r); key=token_hash(d.get('token',''))
    with connect() as c:
        c.execute('BEGIN IMMEDIATE'); row=c.execute("SELECT email FROM mail_tokens WHERE token=? AND purpose='verify' AND expires>?",(key,int(time.time()))).fetchone()
        if not row: raise HTTPException(400,'Invalid or expired link')
        c.execute('INSERT OR IGNORE INTO verified VALUES(?)',row); c.execute('DELETE FROM mail_tokens WHERE token=?',(key,))
    return form_response('login','Email confirmed. You can now sign in.')

@app.get('/forgot')
@app.get('/resend')
def email_form(r:Request):
    return action_form(r.url.path.strip('/'),'<label>Email <input name="email" type="email" required maxlength="254"></label><button>Send email</button>')

@app.post('/forgot')
@app.post('/resend')
async def request_mail(r:Request):
    throttle(r); d=await fields(r); email=d.get('email','').strip().lower(); purpose='reset' if r.url.path=='/forgot' else 'verify'
    with connect() as c:
        exists=c.execute('SELECT 1 FROM users WHERE email=?',(email,)).fetchone(); verified=c.execute('SELECT 1 FROM verified WHERE email=?',(email,)).fetchone()
    if exists and (purpose=='reset' or not verified):
        try: issue_mail(email,purpose)
        except Exception as exc: logging.warning('Mail delivery failed: %s status=%s', type(exc).__name__, getattr(exc,'code',None)) # Same response for eligible and unknown accounts.
    return page('<p>If the account is eligible, an email will be sent.</p><a href="/login">Sign in</a>')

@app.get('/reset')
def reset_form(token:str):
    return action_form('reset',f'<input type="hidden" name="token" value="{html.escape(token,quote=True)}"><label>New password <input name="password" type="password" minlength="12" maxlength="128" required></label><button>Reset password</button>')

@app.post('/reset')
async def reset(r:Request):
    throttle(r); d=await fields(r); pw=d.get('password',''); key=token_hash(d.get('token',''))
    if not 12<=len(pw)<=128: raise HTTPException(400,'Invalid password length')
    salt=secrets.token_hex(16); hashed=digest(pw,salt)
    with connect() as c:
        c.execute('BEGIN IMMEDIATE'); row=c.execute("SELECT email FROM mail_tokens WHERE token=? AND purpose='reset' AND expires>?",(key,int(time.time()))).fetchone()
        if not row: raise HTTPException(400,'Invalid or expired link')
        c.execute('INSERT OR IGNORE INTO verified VALUES(?)',row); c.execute('UPDATE users SET salt=?,digest=? WHERE email=?',(salt,hashed,row[0])); c.execute('DELETE FROM sessions WHERE email=?',row); c.execute('DELETE FROM mail_tokens WHERE email=?',row)
    return form_response('login','Password updated. Please sign in again.')

@app.get('/account')
def account(r:Request):
    if not user(r): return RedirectResponse('/login',303)
    return action_form('delete-account','<p>Permanently delete your account and active sessions.</p><label>Confirm password <input type="password" name="password" required></label><button>Delete my account</button>')

@app.post('/delete-account')
async def delete_account(r:Request):
    email=user(r)
    if not email: raise HTTPException(401)
    throttle(r); d=await fields(r); pw=d.get('password','')
    with connect() as c:
        row=c.execute('SELECT salt,digest FROM users WHERE email=?',(email,)).fetchone()
        if not row or not 12<=len(pw)<=128 or not hmac.compare_digest(digest(pw,row[0]),row[1]): raise HTTPException(403)
        for table in ('sessions','mail_tokens','verified','users'): c.execute(f'DELETE FROM {table} WHERE email=?',(email,))
    resp=RedirectResponse('/login',303); resp.delete_cookie('session',secure=SECURE,httponly=True,samesite='strict'); return resp

@app.get('/privacy')
def privacy():
    return page('<h1>Privacy notice</h1><p>This free reader stores your email, salted password hash, session and verification token hashes to provide account access and deter abuse. Your email appears as a watermark on pages. Verification and reset emails are sent through the configured email provider. Hosting and email providers may process technical logs. Account deletion removes active account records; backups may retain data according to the operator’s retention policy.</p><p>Operator: Tamás Németh. Contact: <a href="https://github.com/Tamas22-cell">GitHub profile</a>.</p><p><a href="/account">Account settings and deletion</a></p>')

@app.get('/health')
def health():
    with fitz.open(BOOK) as doc:
        if len(doc)!=55 or doc.needs_pass: raise HTTPException(503)
    with connect() as c: c.execute('SELECT 1').fetchone()
    return {'status':'ok'}
