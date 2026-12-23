from __future__ import annotations
import os,time,hmac,hashlib,secrets,smtplib,ssl,logging
from contextlib import asynccontextmanager
from email.message import EmailMessage
from typing import Literal
from datetime import date,timedelta
from fastapi import FastAPI,Depends,HTTPException,Request,Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel,EmailStr,Field
from sqlalchemy import select,func
from sqlalchemy.exc import IntegrityError,SQLAlchemyError
from pwdlib import PasswordHash
from jose import jwt,JWTError
from .db.base import Base
from .db.session import engine,get_db,SessionLocal
from .models import User,Department,Challenge,RateLimit,Classroom,Enrollment,Attendance,Audit
SECRET=os.getenv('JWT_SECRET_KEY','')
ADMIN=os.getenv('CLASS_PULSE_ADMIN_EMAIL','').strip().lower()
NAVEEN_ADMIN=os.getenv('NAVEEN_ADMIN_EMAIL','').strip().lower()
NAVEEN_HASH=os.getenv('NAVEEN_ADMIN_PASSWORD_HASH','')
DEMO=os.getenv('DEMO_MODE','false').lower()=='true'
if len(SECRET)<32 and not DEMO: raise RuntimeError('Configure JWT_SECRET_KEY with at least 32 characters')
if not SECRET:SECRET='local-demo-only-not-for-deployment-123456789'
PWD=PasswordHash.recommended()
DUMMY=PWD.hash(secrets.token_hex(24))
ORIGINS=[x.strip() for x in os.getenv('FRONTEND_ORIGINS','http://localhost:5173').split(',') if x.strip()]
COOKIE='classpulse_session'
def ensure_db():
 Base.metadata.create_all(engine)
 with SessionLocal() as db:
  if not db.scalar(select(Department).where(Department.department_name=='General')):
   db.add(Department(department_name='General'))
  if ADMIN and not db.scalar(select(User).where(User.email==ADMIN)):
   db.add(User(email=ADMIN,name='Institution Administrator',role='admin',verified=True,active=True,password_hash=''))
  if NAVEEN_ADMIN and NAVEEN_HASH and NAVEEN_ADMIN!=ADMIN:
   naveen=db.scalar(select(User).where(User.email==NAVEEN_ADMIN))
   if not naveen:db.add(User(email=NAVEEN_ADMIN,name='Naveen',role='admin',verified=True,active=True,password_hash=NAVEEN_HASH))
   elif naveen.role=='admin' and naveen.password_hash!=NAVEEN_HASH:naveen.password_hash=NAVEEN_HASH;naveen.token_version+=1
   elif naveen.role!='admin':logging.error('Reserved administrative email already exists with another role. Manual review required.')
  try: db.commit()
  except IntegrityError:db.rollback()
  # Owner-authorized provisioning is independent from interactive account sign-in.
  if os.getenv('CLASS_PULSE_PRACTICE_SETUP')=='true' and ADMIN:
   actor=db.scalar(select(User).where(User.email==ADMIN,User.role=='admin'))
   count=db.scalar(select(func.count()).select_from(Classroom).where(Classroom.code.like('PRACTICE-%')))
   if actor and count<2:practice_seed(actor,db)
@asynccontextmanager
async def lifespan(app):
 try:ensure_db()
 except SQLAlchemyError as exc:
  logging.error("ClassPulse database startup: %s",str(exc.orig).splitlines()[0] if getattr(exc,"orig",None) else type(exc).__name__)
 yield
app=FastAPI(title='ClassPulse AI',lifespan=lifespan)
app.add_middleware(CORSMiddleware,allow_origins=ORIGINS,allow_credentials=True,allow_methods=['GET','POST','PUT','PATCH','DELETE'],allow_headers=['Content-Type','Authorization'])
@app.middleware('http')
async def security(request,call_next):
 origin=request.headers.get('origin')
 if request.method not in ('GET','HEAD','OPTIONS') and origin:
  same=f'{request.url.scheme}://{request.url.netloc}'
  if origin not in ORIGINS and origin!=same:return Response(status_code=403)
 try:r=await call_next(request)
 except SQLAlchemyError:return Response('{"detail":"Database temporarily unavailable"}',status_code=503,media_type='application/json')
 r.headers['X-Content-Type-Options']='nosniff'
 if request.url.path.startswith('/api/'):r.headers['Cache-Control']='no-store'
 return r
class Register(BaseModel):
 email:EmailStr
 name:str=Field(min_length=2,max_length=100)
 password:str=Field(min_length=10,max_length=128)
 role:Literal['teacher','student']
 department_id:int
 institution_id:str=Field(min_length=2,max_length=80)
class Login(BaseModel):
 email:EmailStr
 password:str=Field(default='',max_length=128)
 expected_role:Literal['student','teacher','admin']|None=None
class EmailOnly(BaseModel):email:EmailStr
class Verify(BaseModel):
 email:EmailStr
 code:str=Field(pattern=r'^\d{6}$')
 purpose:Literal['register','login','reset']
 password:str|None=Field(default=None,min_length=10,max_length=128)
class Profile(BaseModel):name:str=Field(min_length=2,max_length=100)
class DeptInput(BaseModel):department_name:str=Field(min_length=2,max_length=100)
class Active(BaseModel):active:bool
def normalized(e):return str(e).strip().lower()
def is_practice_user(u):return bool(u.institution_id and u.institution_id.startswith("PRACTICE-") and u.email.endswith("@example.com"))
def public(u,db):
 d=db.get(Department,u.department_id) if u.department_id else None
 return {'id':u.id,'email':u.email,'name':u.name,'role':u.role,'department_id':u.department_id,'department_name':d.department_name if d else None,'institution_id':u.institution_id,'verified':u.verified,'active':u.active,'practice':is_practice_user(u)}
def err(status,msg):raise HTTPException(status,msg)
def digest(email,purpose,code):return hmac.new(SECRET.encode(),f'{email}|{purpose}|{code}'.encode(),hashlib.sha256).hexdigest()
def send_otp(email,code,purpose):
 if DEMO:
  # Test harness intercepts this function. Never expose codes in API responses.
  return
 user=os.getenv('SMTP_USER');password=os.getenv('SMTP_APP_PASSWORD')
 if not user or not password:err(503,'Email delivery is not configured. Contact the administrator.')
 msg=EmailMessage();msg['From']=user;msg['To']=email;msg['Subject']='ClassPulse AI verification code'
 msg.set_content(f'Your ClassPulse AI {purpose} code is {code}. It expires in 10 minutes. Do not share this code. If you did not request it, ignore this email.')
 try:
  with smtplib.SMTP_SSL(os.getenv('SMTP_HOST','smtp.gmail.com'),465,timeout=12,context=ssl.create_default_context()) as s:
   s.login(user,password);s.send_message(msg)
 except (OSError,smtplib.SMTPException):err(503,'Email delivery failed. Please try again later.')
def issue(db,email,purpose,request):
 now=int(time.time());bucket=now//3600
 # DB-backed per-address and per-IP rate limits, stored without raw IP addresses.
 ip=request.client.host if request.client else 'unknown'
 tags=['email:'+email,'ip:'+hmac.new(SECRET.encode(),ip.encode(),hashlib.sha256).hexdigest(),'global']
 for tag,limit in zip(tags,[5,15,30]):
  row=db.scalar(select(RateLimit).where(RateLimit.identifier==tag,RateLimit.hour==bucket).with_for_update())
  if row and row.count>=limit:err(429,'Too many verification requests. Please try again later.')
  if row:row.count+=1
  else:db.add(RateLimit(identifier=tag,hour=bucket,count=1))
 c=db.scalar(select(Challenge).where(Challenge.email==email,Challenge.purpose==purpose).with_for_update())
 if c and c.sent>now-60:err(429,'Wait 60 seconds before requesting another code.')
 code=f'{secrets.randbelow(1000000):06d}'
 if not c:c=Challenge(email=email,purpose=purpose,code_hash='',expires=0,sent=0);db.add(c)
 c.code_hash=digest(email,purpose,code);c.expires=now+600;c.sent=now;c.attempts=0;c.consumed=False
 try:db.commit()
 except IntegrityError:db.rollback();err(429,'Please retry shortly.')
 try:send_otp(email,code,purpose)
 except HTTPException:
  c=db.scalar(select(Challenge).where(Challenge.email==email,Challenge.purpose==purpose));c.consumed=True;c.sent=now-60;db.commit();raise
def limit_login(db,request,email):
 now=int(time.time());hour=now//3600
 ip=request.client.host if request.client else 'unknown'
 for tag,limit in [('auth-email:'+normalized(email),5 if normalized(email)==NAVEEN_ADMIN else 25),('auth-ip:'+hmac.new(SECRET.encode(),ip.encode(),hashlib.sha256).hexdigest(),80)]:
  row=db.scalar(select(RateLimit).where(RateLimit.identifier==tag,RateLimit.hour==hour).with_for_update())
  if row and row.count>=limit:err(429,'Too many sign-in attempts. Please retry later.')
  if row:row.count+=1
  else:db.add(RateLimit(identifier=tag,hour=hour,count=1))
 try:db.commit()
 except IntegrityError:db.rollback();err(429,'Please retry shortly.')
def session(u,response):
 now=int(time.time())
 token=jwt.encode({'sub':str(u.id),'ver':u.token_version,'iat':now,'exp':now+3600,'aud':'classpulse'},SECRET,algorithm='HS256')
 response.set_cookie(COOKIE,token,httponly=True,samesite='lax',secure=not DEMO,max_age=3600,path='/')
def current(req:Request,db=Depends(get_db)):
 token=req.cookies.get(COOKIE)
 if not token:err(401,'Please sign in.')
 try:
  data=jwt.decode(token,SECRET,algorithms=['HS256'],audience='classpulse');u=db.get(User,int(data['sub']))
 except (JWTError,KeyError,ValueError):err(401,'Session expired. Sign in again.')
 if not u or not u.verified or not u.active or u.token_version!=data['ver']:err(401,'Session expired. Sign in again.')
 return u
def role(required):
 def check(u=Depends(current)):
  if u.role!=required:err(403,'You do not have permission.')
  return u
 return check
@app.get('/health')
@app.get('/api/health')
def health(db=Depends(get_db)):
 db.execute(select(func.count()).select_from(Department))
 return {'status':'ok','database':'connected','otp':'simulated' if DEMO else ('configured' if os.getenv('SMTP_APP_PASSWORD') and os.getenv('SMTP_USER') else 'not configured'),'mode':'student-workspace','gemini':'configured' if os.getenv('GEMINI_API_KEY') else 'not configured','practice_setup':{'teachers':db.scalar(select(func.count()).select_from(User).where(User.role=='teacher',User.institution_id.like('PRACTICE-%'))),'classrooms':db.scalar(select(func.count()).select_from(Classroom).where(Classroom.code.like('PRACTICE-%'))),'students':db.scalar(select(func.count()).select_from(User).where(User.role=='student',User.institution_id.like('PRACTICE-%')))}}
@app.get('/api/departments')
def departments(db=Depends(get_db)):return [{'id':d.id,'department_name':d.department_name} for d in db.scalars(select(Department).order_by(Department.department_name))]
@app.post('/api/auth/register')
def register(b:Register,req:Request,db=Depends(get_db)):
 email=normalized(b.email)
 if b.institution_id.strip().upper().startswith('PRACTICE-'):err(400,'Reserved institutional identifier.')
 if email in (ADMIN,NAVEEN_ADMIN):err(403,'Administrator accounts cannot be registered here.')
 if not db.get(Department,b.department_id):err(400,'Select a valid department.')
 existing=db.scalar(select(User).where(User.email==email))
 if existing:err(409,'Account exists. Sign in or reset your password.')
 u=User(email=email,name=b.name.strip(),password_hash=PWD.hash(b.password),role=b.role,department_id=b.department_id,institution_id=b.institution_id.strip(),verified=False,active=True)
 db.add(u)
 try:db.commit()
 except IntegrityError:db.rollback();err(409,'Email or institutional ID already registered.')
 issue(db,email,'register',req)
 return {'next':'otp','purpose':'register','message':'Check your email for a verification code.'}
@app.post('/api/auth/login')
def login(b:Login,req:Request,response:Response,db=Depends(get_db)):
 limit_login(db,req,b.email)
 email=normalized(b.email);u=db.scalar(select(User).where(User.email==email))
 if u and is_practice_user(u):err(401,'Practice records do not have sign-in access.')
 if b.expected_role and (not u or u.role!=b.expected_role):err(401,'Use a registered account of the selected role.')
 if u and u.role=='admin' and email==ADMIN and u.active:
  issue(db,email,'login',req);return {'next':'otp','purpose':'login'}
 valid=PWD.verify(b.password,u.password_hash if u and u.password_hash else DUMMY)
 if not u or not valid or not u.active:err(401,'Invalid email or password.')
 if u.role=='admin':
  if email!=NAVEEN_ADMIN or not NAVEEN_HASH or not u.verified:err(403,'Administrator sign-in is not configured.')
  session(u,response);return {'next':'dashboard','user':public(u,db)}
 purpose='login' if u.verified else 'register'
 issue(db,email,purpose,req);return {'next':'otp','purpose':purpose}
@app.post('/api/auth/resend')
def resend(b:EmailOnly,req:Request,db=Depends(get_db)):
 # Password must be revalidated through login for student/teacher. Admin OTP is passwordless.
 err(400,'Return to sign in to request a new code.')
@app.post('/api/auth/forgot')
def forgot(b:EmailOnly,req:Request,db=Depends(get_db)):
 email=normalized(b.email);u=db.scalar(select(User).where(User.email==email))
 if u and u.role!='admin' and u.active and not is_practice_user(u):issue(db,email,'reset',req)
 return {'next':'otp','purpose':'reset','message':'If eligible, the account will receive a code.'}
@app.post('/api/auth/verify')
def verify(b:Verify,response:Response,db=Depends(get_db)):
 email=normalized(b.email);u=db.scalar(select(User).where(User.email==email).with_for_update())
 c=db.scalar(select(Challenge).where(Challenge.email==email,Challenge.purpose==b.purpose).with_for_update())
 if not u or is_practice_user(u) or (u.role=='admin' and u.email!=ADMIN) or not u.active or not c or c.consumed or c.expires<int(time.time()) or c.attempts>=5:err(400,'Invalid or expired code. Request another.')
 c.attempts+=1
 if not hmac.compare_digest(c.code_hash,digest(email,b.purpose,b.code)):
  db.commit();err(400,'Invalid or expired code.')
 if b.purpose=='reset':
  if not b.password or u.role=='admin':db.rollback();err(400,'A new password is required.')
  u.password_hash=PWD.hash(b.password);u.token_version+=1
 c.consumed=True;u.verified=True;db.commit();session(u,response)
 return public(u,db)
@app.get('/api/auth/me')
def me(u=Depends(current),db=Depends(get_db)):return public(u,db)
@app.post('/api/auth/logout')
def logout(response:Response,u=Depends(current),db=Depends(get_db)):
 u.token_version+=1;db.commit();response.delete_cookie(COOKIE,path='/');return {'ok':True}
@app.get('/api/users/profile')
def profile(u=Depends(current),db=Depends(get_db)):return public(u,db)
@app.put('/api/users/profile')
def update_profile(b:Profile,u=Depends(current),db=Depends(get_db)):
 u.name=b.name.strip();db.commit();return public(u,db)
@app.get('/api/admin/dashboard')
def admin_dashboard(u=Depends(role('admin')),db=Depends(get_db)):
 counts={r:db.scalar(select(func.count()).select_from(User).where(User.role==r,User.verified==True,User.active==True)) for r in ('student','teacher','admin')}
 practice_classes=db.scalar(select(func.count()).select_from(Classroom).where(Classroom.code.like('PRACTICE-%')))
 practice_teachers=db.scalar(select(func.count()).select_from(User).where(User.role=='teacher',User.institution_id.like('PRACTICE-%')))
 practice_students=db.scalar(select(func.count()).select_from(User).where(User.role=='student',User.institution_id.like('PRACTICE-%')))
 return {'counts':counts,'departments':db.scalar(select(func.count()).select_from(Department)),'classrooms':db.scalar(select(func.count()).select_from(Classroom).where(Classroom.active==True,~Classroom.code.like('PRACTICE-%'))),'attendance_records':db.scalar(select(func.count()).select_from(Attendance).join(Classroom,Classroom.id==Attendance.classroom_id).where(~Classroom.code.like('PRACTICE-%'))),'practice':{'teachers':practice_teachers,'students':practice_students,'classrooms':practice_classes},'mode':'Manual attendance and classroom management'}
@app.get('/api/admin/users')
def admin_users(u=Depends(role('admin')),db=Depends(get_db)):
 return [public(x,db) for x in db.scalars(select(User).order_by(User.id.desc()).limit(200))]
@app.patch('/api/admin/users/{uid}')
def set_active(uid:int,b:Active,u=Depends(role('admin')),db=Depends(get_db)):
 a=db.get(User,uid)
 if not a:err(404,'User not found.')
 if a.role=='admin':err(403,'Administrator cannot be disabled here.')
 if is_practice_user(a):err(403,'Practice records cannot be activated for sign-in.')
 a.active=b.active;a.token_version+=1;record(db,u,'activate-user' if b.active else 'disable-user',str(a.id));db.commit();return public(a,db)
@app.post('/api/departments')
def create_department(b:DeptInput,u=Depends(role('admin')),db=Depends(get_db)):
 d=Department(department_name=b.department_name.strip());db.add(d);record(db,u,'create-department',b.department_name.strip())
 try:db.commit()
 except IntegrityError:db.rollback();err(409,'Department exists.')
 return {'id':d.id,'department_name':d.department_name}
@app.get('/api/teacher/dashboard')
def teacher(u=Depends(role('teacher')),db=Depends(get_db)):
 return {'students':db.scalar(select(func.count()).select_from(User).where(User.role=='student',User.department_id==u.department_id,User.active==True,User.verified==True)),'mode':'Manual attendance; no automated monitoring.'}
@app.get('/api/student/dashboard')
def student(u=Depends(role('student'))):return {'mode':'Manual attendance; no automated monitoring.'}

# Administrative and classroom workflows. No camera/biometric data is collected.
def record(db,actor,action,target):db.add(Audit(actor_id=actor.id,action=action,target=str(target)[:100],created_at=int(time.time())))
class UserPatch(BaseModel):
 role:Literal['student','teacher']
 department_id:int
class ClassInput(BaseModel):
 name:str=Field(min_length=2,max_length=100)
 code:str=Field(min_length=2,max_length=30)
 teacher_id:int
 department_id:int
 schedule:str=Field(default='',max_length=150)
class EnrollInput(BaseModel):student_id:int
class AttendanceInput(BaseModel):
 student_id:int
 date:date
 status:Literal['present','absent','late','excused']
@app.put('/api/admin/users/{uid}')
def edit_user(uid:int,b:UserPatch,u=Depends(role('admin')),db=Depends(get_db)):
 target=db.get(User,uid)
 if not target:err(404,'User not found.')
 if target.role=='admin' or is_practice_user(target):err(403,'Administrator and practice accounts are protected.')
 if not db.get(Department,b.department_id):err(400,'Invalid department.')
 linked=db.scalar(select(Enrollment.id).where(Enrollment.student_id==uid)) or db.scalar(select(Classroom.id).where(Classroom.teacher_id==uid,Classroom.active==True))
 if linked and (target.role!=b.role or target.department_id!=b.department_id):err(409,'Remove active classroom assignments before changing role or department.')
 target.role=b.role;target.department_id=b.department_id;target.token_version+=1;record(db,u,'edit-user',uid);db.commit();return public(target,db)
@app.put('/api/departments/{did}')
def edit_dept(did:int,b:DeptInput,u=Depends(role('admin')),db=Depends(get_db)):
 d=db.get(Department,did)
 if not d:err(404,'Department not found.')
 d.department_name=b.department_name.strip();record(db,u,'rename-department',did)
 try:db.commit()
 except IntegrityError:db.rollback();err(409,'Department name already exists.')
 return {'id':d.id,'department_name':d.department_name}
@app.delete('/api/departments/{did}')
def delete_dept(did:int,u=Depends(role('admin')),db=Depends(get_db)):
 d=db.get(Department,did)
 if not d:err(404,'Department not found.')
 if d.department_name=='General':err(403,'The default department is protected.')
 if db.scalar(select(User.id).where(User.department_id==did).limit(1)) or db.scalar(select(Classroom.id).where(Classroom.department_id==did).limit(1)):err(409,'Department has linked accounts or classrooms.')
 db.delete(d);record(db,u,'delete-department',did);db.commit();return {'ok':True}
def class_dict(c,db):
 t=db.get(User,c.teacher_id);d=db.get(Department,c.department_id)
 return {'id':c.id,'name':c.name,'code':c.code,'teacher_id':c.teacher_id,'teacher_name':t.name if t else '', 'department_id':c.department_id,'department_name':d.department_name if d else '', 'schedule':c.schedule,'active':c.active,'practice':c.code.startswith('PRACTICE-'),'students':db.scalar(select(func.count()).select_from(Enrollment).where(Enrollment.classroom_id==c.id))}
def class_access(cid,u,db,write=False):
 c=db.get(Classroom,cid)
 if not c:err(404,'Classroom not found.')
 if u.role=='admin':return c
 if u.role=='teacher' and c.teacher_id==u.id and (c.active or not write):return c
 if not write and u.role=='student' and db.scalar(select(Enrollment.id).where(Enrollment.classroom_id==cid,Enrollment.student_id==u.id)):return c
 err(403,'You do not have access to this classroom.')
@app.get('/api/classes')
def classes(u=Depends(current),db=Depends(get_db)):
 q=select(Classroom)
 if u.role=='teacher':q=q.where(Classroom.teacher_id==u.id)
 if u.role=='student':q=q.join(Enrollment,Enrollment.classroom_id==Classroom.id).where(Enrollment.student_id==u.id)
 return [class_dict(c,db) for c in db.scalars(q.order_by(Classroom.code))]
def validate_assignment(b,db):
 if b.code.strip().upper().startswith('PRACTICE-'):err(400,'This classroom code prefix is reserved for practice records.')
 t=db.get(User,b.teacher_id)
 if not t or t.role!='teacher' or not t.verified or not t.active or t.department_id!=b.department_id:err(400,'Choose an active verified teacher in this department.')
 if not db.get(Department,b.department_id):err(400,'Invalid department.')
@app.post('/api/classes')
def create_class(b:ClassInput,u=Depends(role('admin')),db=Depends(get_db)):
 validate_assignment(b,db)
 c=Classroom(**b.model_dump());db.add(c);record(db,u,'create-class',b.code)
 try:db.commit()
 except IntegrityError:db.rollback();err(409,'Class code already exists.')
 return class_dict(c,db)
@app.put('/api/classes/{cid}')
def edit_class(cid:int,b:ClassInput,u=Depends(role('admin')),db=Depends(get_db)):
 c=class_access(cid,u,db,True);
 if c.code.startswith('PRACTICE-'):err(403,'Practice classroom details are read-only.')
 validate_assignment(b,db)
 if c.department_id!=b.department_id and db.scalar(select(Enrollment.id).where(Enrollment.classroom_id==cid).limit(1)):err(409,'Classroom has enrolled students; department cannot change.')
 for k,v in b.model_dump().items():setattr(c,k,v)
 record(db,u,'edit-class',cid)
 try:db.commit()
 except IntegrityError:db.rollback();err(409,'Class code already exists.')
 return class_dict(c,db)
@app.patch('/api/classes/{cid}')
def archive_class(cid:int,b:Active,u=Depends(role('admin')),db=Depends(get_db)):
 c=class_access(cid,u,db,True);c.active=b.active;record(db,u,'restore-class' if b.active else 'archive-class',cid);db.commit();return class_dict(c,db)
@app.get('/api/classes/{cid}/enrollments')
def roster(cid:int,u=Depends(current),db=Depends(get_db)):
 c=class_access(cid,u,db)
 if u.role=='student':err(403,'Student roster is private.')
 q=select(User).join(Enrollment,Enrollment.student_id==User.id).where(Enrollment.classroom_id==cid)
 return [{'id':x.id,'name':x.name,'institution_id':x.institution_id,'active':x.active,'practice':is_practice_user(x)} for x in db.scalars(q.order_by(User.name))]
@app.post('/api/classes/{cid}/enrollments')
def enroll(cid:int,b:EnrollInput,u=Depends(role('admin')),db=Depends(get_db)):
 c=class_access(cid,u,db,True);x=db.get(User,b.student_id)
 if c.code.startswith('PRACTICE-') or (x and is_practice_user(x)):err(403,'Practice records are kept separate from real classrooms.')
 if not c.active or not x or x.role!='student' or not x.verified or not x.active or x.department_id!=c.department_id:err(400,'Choose an active verified student in the classroom department.')
 db.add(Enrollment(classroom_id=cid,student_id=x.id));record(db,u,'enroll-student',f'{cid}:{x.id}')
 try:db.commit()
 except IntegrityError:db.rollback();err(409,'Student already enrolled.')
 return {'ok':True}
@app.delete('/api/classes/{cid}/enrollments/{sid}')
def remove_enrollment(cid:int,sid:int,u=Depends(role('admin')),db=Depends(get_db)):
 class_access(cid,u,db,True);e=db.scalar(select(Enrollment).where(Enrollment.classroom_id==cid,Enrollment.student_id==sid))
 if not e:err(404,'Enrollment not found.')
 if db.scalar(select(Attendance.id).where(Attendance.classroom_id==cid,Attendance.student_id==sid).limit(1)):err(409,'Attendance history exists; preserve the enrollment and archive the classroom instead.')
 db.delete(e);record(db,u,'remove-enrollment',f'{cid}:{sid}');db.commit();return {'ok':True}
@app.get('/api/classes/{cid}/attendance')
def attendance(cid:int,on:str|None=None,u=Depends(current),db=Depends(get_db)):
 class_access(cid,u,db)
 q=select(Attendance,User.name).join(User,User.id==Attendance.student_id).where(Attendance.classroom_id==cid)
 if on:q=q.where(Attendance.date==on)
 if u.role=='student':q=q.where(Attendance.student_id==u.id)
 return [{'student_id':a.student_id,'student_name':n,'date':a.date,'status':a.status} for a,n in db.execute(q.order_by(Attendance.date.desc(),User.name)).all()]
@app.put('/api/classes/{cid}/attendance')
def mark_attendance(cid:int,b:AttendanceInput,u=Depends(current),db=Depends(get_db)):
 c=class_access(cid,u,db,True)
 if u.role not in ('admin','teacher') or not c.active or c.code.startswith('PRACTICE-'):err(403,'Attendance editing is unavailable for practice records.')
 if b.date>date.today():err(400,'Attendance cannot be marked for future dates.')
 if not db.scalar(select(Enrollment.id).where(Enrollment.classroom_id==cid,Enrollment.student_id==b.student_id)):err(400,'Student is not enrolled.')
 a=db.scalar(select(Attendance).where(Attendance.classroom_id==cid,Attendance.student_id==b.student_id,Attendance.date==str(b.date)).with_for_update())
 if not a:a=Attendance(classroom_id=cid,student_id=b.student_id,date=str(b.date),status=b.status,marked_by=u.id);db.add(a)
 else:a.status=b.status;a.marked_by=u.id
 record(db,u,'mark-attendance',f'{cid}:{b.student_id}:{b.date}')
 try:db.commit()
 except IntegrityError:db.rollback();err(409,'Concurrent update. Refresh and retry.')
 return {'ok':True}
@app.get('/api/admin/audit')
def audit(u=Depends(role('admin')),db=Depends(get_db)):
 return [{'action':a.action,'target':a.target,'actor':n,'time':a.created_at} for a,n in db.execute(select(Audit,User.name).join(User,User.id==Audit.actor_id).order_by(Audit.id.desc()).limit(300)).all()]

class TeacherCreate(BaseModel):
 name:str=Field(min_length=2,max_length=100)
 email:EmailStr
 institution_id:str=Field(min_length=2,max_length=80)
 department_id:int
 password:str|None=Field(default=None,min_length=10,max_length=128)
@app.post('/api/admin/teachers')
def add_teacher(b:TeacherCreate,u=Depends(role('admin')),db=Depends(get_db)):
 email=normalized(b.email);institution=b.institution_id.strip()
 if email in (ADMIN,NAVEEN_ADMIN) or institution.upper().startswith('PRACTICE-'):err(400,'Reserved account details.')
 if not db.get(Department,b.department_id):err(400,'Choose a valid department.')
 if not b.name.strip() or not institution:err(400,'Name and institutional ID are required.')
 t=User(email=email,name=b.name.strip(),role='teacher',department_id=b.department_id,institution_id=institution,verified=False,active=True,password_hash=PWD.hash(b.password or secrets.token_urlsafe(32)))
 db.add(t);record(db,u,'create-teacher',institution)
 try:db.commit()
 except IntegrityError:db.rollback();err(409,'Email or institutional ID is already in use.')
 return {**public(t,db),'message':'Teacher created. They must verify their email with OTP. If no temporary password was set, use Forgot password.'}
@app.post('/api/admin/practice-seed')
def practice_seed(u=Depends(role('admin')),db=Depends(get_db)):
 # One atomic, idempotent practice setup. Reserved, non-deliverable accounts remain disabled.
 from .models import LectureNote
 d=db.scalar(select(Department).where(Department.department_name=='General').with_for_update())
 if not d:err(409,'Default department is not available.')
 presets=[
 ('PY','Aarav Mehta','Python Foundations','Monday 10:00-11:00 · Wednesday 10:00-11:00',
  [('Python functions','Functions define reusable blocks of code. Parameters provide inputs; return sends results to the caller.'),('Loops in Python','A for loop iterates over a sequence. A while loop repeats while its condition is true.')]),
 ('DB','Priya Rao','Database Systems','Tuesday 11:00-12:00 · Thursday 11:00-12:00',
  [('Relational databases','Relational databases organize data in tables. A primary key uniquely identifies a record; foreign keys establish relationships.'),('SQL queries','SELECT reads data; WHERE filters rows; JOIN combines related tables. Aggregate functions summarize multiple rows.')])]
 names=[['Ananya Sharma','Rohan Verma'],['Meera Iyer','Arjun Reddy']]
 for index,(tag,tname,cname,schedule,lessons) in enumerate(presets):
  ccode='PRACTICE-'+tag+'101'
  if db.scalar(select(Classroom).where(Classroom.code==ccode)):continue
  tid='PRACTICE-TEACHER-'+tag;te=tag.lower()+'.teacher.practice@example.com'
  t=db.scalar(select(User).where(User.institution_id==tid))
  if not t:
   t=User(email=te,name=tname,role='teacher',department_id=d.id,institution_id=tid,verified=False,active=False,password_hash='')
   db.add(t);db.flush()
  elif not is_practice_user(t):err(409,'A conflicting record exists.')
  c=Classroom(name=cname,code=ccode,department_id=d.id,teacher_id=t.id,schedule=schedule,active=True);db.add(c);db.flush()
  for j,student_name in enumerate(names[index],1):
   inst=f'PRACTICE-STUDENT-{tag}-{j}'
   st=db.scalar(select(User).where(User.institution_id==inst))
   if not st:
    st=User(email=f'{tag.lower()}.student{j}.practice@example.com',name=student_name,role='student',department_id=d.id,institution_id=inst,verified=False,active=False,password_hash='')
    db.add(st);db.flush()
   elif not is_practice_user(st):err(409,'A conflicting record exists.')
   db.add(Enrollment(classroom_id=c.id,student_id=st.id))
   for delta,status in [(2,'present'),(1,'present' if j==1 else 'absent')]:
    db.add(Attendance(classroom_id=c.id,student_id=st.id,date=str(date.today()-timedelta(days=delta)),status=status,marked_by=u.id))
  for title,body in lessons:
   db.add(LectureNote(classroom_id=c.id,author_id=t.id,title=title,body=body,allow_ai=False,created_at=int(time.time())))
  record(db,u,'create-practice-classroom',c.id)
 try:db.commit()
 except IntegrityError:db.rollback();err(409,'Practice setup conflict. No partial records were saved.')
 return {'teachers':db.scalar(select(func.count()).select_from(User).where(User.role=='teacher',User.institution_id.like('PRACTICE-%'))),'classrooms':db.scalar(select(func.count()).select_from(Classroom).where(Classroom.code.like('PRACTICE-%'))),'students':db.scalar(select(func.count()).select_from(User).where(User.role=='student',User.institution_id.like('PRACTICE-%'))),'label':'Fictional practice records, separate from real accounts.'}

from .student import router as student_router
app.include_router(student_router)
