from fastapi.testclient import TestClient
from app import main
from app.db.base import Base
from app.db.session import engine
def test_teacher_provision_and_practice(monkeypatch):
 assert engine.dialect.name=='sqlite'
 Base.metadata.drop_all(engine)
 codes={}
 monkeypatch.setattr(main,'send_otp',lambda email,code,purpose:codes.__setitem__((email,purpose),code))
 monkeypatch.setattr(main,'NAVEEN_ADMIN','admin-provision@example.com')
 monkeypatch.setattr(main,'NAVEEN_HASH',main.PWD.hash('SyntheticAdminPassword!'))
 with TestClient(main.app) as c:
  assert c.post('/api/admin/teachers',json={'name':'Teacher Test','email':'faculty@example.com','institution_id':'T1','department_id':1}).status_code==401
  assert c.post('/api/auth/login',json={'email':'admin-provision@example.com','password':'SyntheticAdminPassword!'}).json()['next']=='dashboard'
  d=c.get('/api/departments').json()[0]['id']
  r=c.post('/api/admin/teachers',json={'name':'Teacher Test','email':'faculty@example.com','institution_id':'T1','department_id':d,'password':'SyntheticTeacherPass!'})
  assert r.status_code==200,r.text
  assert r.json()['verified']==False and r.json()['active']==True and len(codes)==0
  r=c.post('/api/admin/practice-seed',json={});assert r.status_code==200,r.text
  assert (r.json()['teachers'],r.json()['classrooms'],r.json()['students'])==(2,2,4)
  assert c.post('/api/admin/practice-seed',json={}).json()['students']==4
  stats=c.get('/api/admin/dashboard').json();assert stats['counts']['teacher']==0 and stats['practice']['teachers']==2
  classes=c.get('/api/classes').json();assert len(classes)==2 and all(x['practice'] for x in classes)
  assert all(len(c.get(f"/api/classes/{x['id']}/enrollments").json())==2 for x in classes)
  assert all(len(c.get(f"/api/classes/{x['id']}/attendance").json())==4 for x in classes)
  assert len(c.get('/api/notes').json())==4
  assert c.post('/api/auth/logout').status_code==200
  assert c.post('/api/auth/login',json={'email':'py.teacher.practice@example.com','password':''}).status_code==401
  r=c.post('/api/auth/login',json={'email':'faculty@example.com','password':'SyntheticTeacherPass!','expected_role':'teacher'});assert r.status_code==200 and r.json()['purpose']=='register'
  assert c.post('/api/auth/verify',json={'email':'faculty@example.com','code':codes['faculty@example.com','register'],'purpose':'register'}).status_code==200
  assert c.get('/api/teacher/dashboard').status_code==200
  assert c.get('/api/admin/users').status_code==403
