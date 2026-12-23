import {useState} from 'react';
import {UserPlus} from 'lucide-react';
import {api,post} from '../lib/api';
type Dept={id:number;department_name:string};
export default function AddTeacher({depts,onAdded}:{depts:Dept[];onAdded:()=>void}){
 const [open,setOpen]=useState(false),[name,setName]=useState(''),[email,setEmail]=useState(''),[department,setDepartment]=useState(''),[id,setId]=useState(''),[password,setPassword]=useState(''),[busy,setBusy]=useState(false),[error,setError]=useState(''),[message,setMessage]=useState('');
 return <div className="add-teacher"><button className="primary" onClick={()=>setOpen(!open)}><UserPlus size={18}/> {open?'Close Teacher Form':'Add Teacher'}</button>{message&&<p className="success">{message}</p>}{open&&<form className="teacher-form" onSubmit={async e=>{e.preventDefault();setError('');setBusy(true);try{const r=await api('/admin/teachers',post({name,email,department_id:Number(department),institution_id:id,password:password||null}));setMessage(r.message);setName('');setEmail('');setId('');setPassword('');setOpen(false);onAdded()}catch(e){setError((e as Error).message)}finally{setBusy(false)}}}>
 <label>Teacher full name<input className="input-field" value={name} onChange={e=>setName(e.target.value)} required minLength={2} maxLength={100}/></label>
 <label>Teacher email<input className="input-field" type="email" value={email} onChange={e=>setEmail(e.target.value)} required/></label>
 <label>Faculty ID<input className="input-field" value={id} onChange={e=>setId(e.target.value)} required minLength={2} maxLength={80}/></label>
 <label>Assign department<select aria-label="Assign department" className="input-field" value={department} onChange={e=>setDepartment(e.target.value)} required><option value="">Select a department</option>{depts.map(d=><option key={d.id} value={d.id}>{d.department_name}</option>)}</select></label>
 <label>Temporary password (optional)<input className="input-field" type="password" minLength={10} autoComplete="new-password" value={password} onChange={e=>setPassword(e.target.value)}/></label>
 <div className="teacher-form-actions"><button className="primary" disabled={busy}>{busy?'Adding…':'Create Teacher Account'}</button><button type="button" className="secondary" onClick={()=>setOpen(false)}>Cancel</button></div><p className="teacher-help">The teacher must verify their email by OTP. If no password is set, they can use Forgot password to set one securely.</p>
 {error&&<div role="alert" className="error">{error}</div>}</form>}</div>
}
