// Run as the Ubuntu user. Only the intent label crosses back into Docker.
const http = require('node:http');
const fs = require('node:fs');
const socket = process.env.RUNTIME_DIRECTORY + '/intent.sock';
const labels = ['summary', 'fix', 'release', 'other'];
let busy = false;
async function classify(question) {
  const result = await fetch('http://127.0.0.1:11434/api/generate', {
    method: 'POST', signal: AbortSignal.timeout(55000), redirect: 'error',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({model:'qwen3:4b', stream:false, think:false,
      options:{temperature:0,num_ctx:1024,num_predict:32},
      format:{type:'object',properties:{intent:{type:'string',enum:labels}},required:['intent'],additionalProperties:false},
      prompt:'/no_think\nClassify a question about a scanner report. summary for explaining or listing findings, fix for remediation, release for workflow status, other for unrelated. Return JSON only. Question: '+JSON.stringify(question)})
  });
  const data = await result.json();
  if (!result.ok || data.done_reason !== 'stop') throw Error();
  const {intent} = JSON.parse(data.response);
  if (!labels.includes(intent)) throw Error();
  return intent;
}
process.umask(0o077);
if (fs.existsSync(socket) && fs.lstatSync(socket).isSocket()) fs.unlinkSync(socket);
http.createServer(async (req,res)=>{
  if (busy || req.method !== 'POST') return res.writeHead(503).end();
  busy = true;
  try {
    let question = '';
    for await (const chunk of req.setEncoding('utf8')) {
      question += chunk;
      if (question.length > 500) throw Error();
    }
    res.end(await classify(question));
  } catch { res.writeHead(503).end(); } finally { busy = false; }
}).listen(socket);
