'use strict';
const fs = require('node:fs');
const crypto = require('node:crypto');
const dir = __dirname + '/data';
const noFix = 'No fixed version listed. Check the vendor advisory before rebuilding.';
function evaluate(report, records, now = Date.now()) {
  const {run, rows, missing} = report;
  if (!run?.repo || !run.sha || !run.id || !run.attempt || !Array.isArray(rows) || !Array.isArray(missing)) throw Error('Invalid report');
  const items = new Map();
  for (const row of rows) {
    const {tool, code, target, location, severity, fix} = row;
    if (tool === 'Trivy' && ['LOW','MEDIUM','UNKNOWN'].includes(severity)) continue;
    const fields = [run.repo,run.sha,run.id,run.attempt,tool,code,target,location,severity,fix];
    const key = crypto.createHash('sha256').update(JSON.stringify(fields)).digest('hex');
    const eligible = tool === 'Trivy' && severity === 'HIGH' && fix === noFix && [code,target,location].every(x=>typeof x === 'string' && x.trim());
    items.set(key,{key,code,target,location,severity,eligible});
  }
  const history = records.map(r=>({...r,status:r.decision === 'reject' ? 'Rejected' : r.expires <= now ? 'Expired' : !items.get(r.key)?.eligible ? 'Out of scope' : r.decision === 'approve' ? 'Approved' : 'Pending'}));
  for (const item of items.values()) {
    item.status = item.eligible ? history.find(r=>r.key===item.key && ['Approved','Pending'].includes(r.status))?.status || 'Open' : 'Fix required';
  }
  const findings = [...items.values()];
  const blocked = findings.filter(x=>x.status!=='Approved').length;
  const complete = !missing.length && run.status === 'completed' && run.conclusion === 'success';
  return {run,complete,blocked,pass:false, release_authorized:false, authority:'external-policy-only',findings,history};
}
function snapshot() {
  const files = fs.readdirSync(dir).filter(n=>/^risk-[a-f0-9-]+[.]json$/.test(n));
  const read = file=>JSON.parse(fs.readFileSync(dir+'/'+file,'utf8'));
  return evaluate(read('reports.json'),files.map(read).sort((a,b)=>b.created-a.created));
}
function text(value,max=500) {
  if (typeof value !== 'string' || !value.trim() || value.length>max || /[\x00-\x08\x0b-\x1f]/.test(value)) throw Error('Invalid field');
  return value.trim();
}
function request({key,requester,reason,controls,expires}) {
  throw Error('Local exception creation disabled');

  const state = snapshot();
  const item = state.findings.find(x=>x.key===key && x.status==='Open');
  if (!state.complete || !item || !Number.isSafeInteger(expires) || expires<=Date.now()) throw Error('Invalid scope or expiry');
  const id = crypto.randomUUID();
  const record = {id,key,code:item.code,target:item.target,location:item.location,severity:item.severity,run:state.run,created:Date.now(),requester:text(requester,80),reason:text(reason),controls:text(controls),expires};
  fs.writeFileSync(dir+'/risk-'+id+'.json',JSON.stringify(record),{flag:'wx',mode:0o600});
  return id;
}
function review(id,decision,reviewer,note) {
  throw Error('Local risk approval disabled');

  const state = snapshot();
  const record = state.history.find(x=>x.id===id);
  reviewer = text(reviewer,80);
  if (!state.complete || record?.status!=='Pending' || !['approve','reject'].includes(decision) || reviewer.toLowerCase()===record.requester.toLowerCase()) throw Error('Invalid review or scope');
  const file = dir+'/risk-'+id+'.json';
  const tmp = file+'.review';
  const fd = fs.openSync(tmp,'wx',0o600);
  try {
    if (JSON.parse(fs.readFileSync(file)).decision || record.expires<=Date.now()) throw Error('Review closed');
    delete record.status;
    fs.writeFileSync(fd,JSON.stringify({...record,reviewer,decision,note:text(note),reviewed:Date.now()}));
    fs.renameSync(tmp,file);
  } finally { fs.closeSync(fd); if (fs.existsSync(tmp)) fs.unlinkSync(tmp); }
}
module.exports = {evaluate,snapshot,request,review};
if (require.main===module) {
  const [action,id,reviewer,note] = process.argv.slice(2);
  if (action==='gate') {
    const {complete,blocked,pass} = snapshot();
    console.log({complete,blocked,pass});
    process.exitCode = pass ? 0 : 1;
  } else if (action==='list') console.log(JSON.stringify(snapshot().history,null,2));
  else review(id,action,reviewer,note);
}
