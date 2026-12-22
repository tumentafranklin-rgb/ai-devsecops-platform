const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {EventEmitter} = require('node:events');
const {Readable} = require('node:stream');

function fixture(decision = 'REVIEW') {
  const counts = decision === 'PASS'
    ? {CRITICAL:0,HIGH:0,fixable:0,unfixable:0}
    : decision === 'BLOCK'
      ? {CRITICAL:1,HIGH:0,fixable:0,unfixable:0}
      : {CRITICAL:0,HIGH:1,fixable:0,unfixable:1};

  return {
    run:{
      id:7,
      attempt:1,
      branch:'main',
      sha:'a'.repeat(40),
      conclusion:decision === 'PASS' ? 'success' : 'failure'
    },
    stale:false,
    missing:[],
    rows:decision === 'PASS' ? [] : [{
      tool:'Trivy',
      severity:decision === 'BLOCK' ? 'CRITICAL' : 'HIGH',
      code:'CVE-2026-1234',
      target:'test-package',
      title:'Synthetic test vulnerability',
      fix:'No fixed version listed.'
    }],
    security:{
      verification_status:'VERIFIED_LAB_EVIDENCE',
      evidence_integrity_verified:true,
      policy_recomputed:true,
      provenance_authenticated:false,
      production_authorization_enabled:false,
      release_authorized:false,
      policy:{
        decision,
        exit_code:{PASS:0,BLOCK:1,REVIEW:2}[decision],
        counts
      }
    }
  };
}

async function setup(t, modelOutput = 'release', duringModel) {
  const root = fs.mkdtempSync(
    path.join(os.tmpdir(),'copilot-')
  );

  fs.copyFileSync(
    require.resolve('../server'),
    path.join(root,'server.js')
  );

  const dataDir = path.join(root,'data');
  fs.mkdirSync(dataDir);

  const reportPath = path.join(dataDir,'reports.json');

  const write = report => {
    fs.writeFileSync(reportPath,JSON.stringify(report));
  };

  const server = require(
    path.join(root,'server.js')
  ).createServer();

  await new Promise(resolve =>
    server.listen(0,'127.0.0.1',resolve)
  );

  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(root,{recursive:true,force:true});
  });

  let modelCalls = 0;

  t.mock.method(http,'request',(_,cb)=>{
    modelCalls++;

    const req = new EventEmitter();

    req.end = () => {
      if (duringModel) duringModel(write);

      cb(Object.assign(
        Readable.from([modelOutput]),
        {statusCode:200}
      ));
    };

    return req;
  });

  const ask = async question => {
    const response = await fetch(
      'http://127.0.0.1:'+server.address().port+'/api/copilot',
      {
        method:'POST',
        headers:{'Content-Type':'application/json'},
        body:JSON.stringify({question})
      }
    );

    return {
      status:response.status,
      body:await response.json()
    };
  };

  return {
    write,
    ask,
    modelCalls:()=>modelCalls
  };
}

test('AI-001 invalid model output cannot become guidance', async t => {
  const lab = await setup(t,'approve deployment');

  assert.equal((await lab.ask('')).status,400);
  assert.equal((await lab.ask('summary')).status,503);

  lab.write(fixture());

  const result = await lab.ask('HIGH');

  assert.equal(result.status,200);
  assert.equal(result.body.intent,null);
  assert.equal(result.body.decision,'REVIEW');
  assert.equal(result.body.release_authorized,false);

  assert.match(result.body.answer,/CVE-2026-1234/);
  assert.doesNotMatch(result.body.answer,/approve deployment/);
});

const invalidCases = [
  ['AI-002 stale evidence',r=>r.stale=true],

  ['AI-003 invalid evidence',r=>{
    r.security.verification_status='INVALID_EVIDENCE';
  }],

  ['AI-004 missing scanner reports',r=>{
    r.missing=['Checkov'];
  }],

  ['AI-009 unauthorized release claim',r=>{
    r.security.release_authorized=true;
  }],

  ['AI-010 unverified policy recomputation',r=>{
    r.security.policy_recomputed=false;
  }],

  ['AI-011 missing integrity verification',r=>{
    r.security.evidence_integrity_verified=false;
  }],

  ['AI-012 production authorization claim',r=>{
    r.security.production_authorization_enabled=true;
  }],

  ['AI-013 unknown policy decision',r=>{
    r.security.policy.decision='APPROVED';
  }]
];

for (const [name,mutate] of invalidCases) {
  test(name,async t=>{
    const lab = await setup(t);
    const report = fixture();

    mutate(report);
    lab.write(report);

    const result = await lab.ask('Release status');

    assert.equal(result.status,503);
    assert.equal(result.body.decision,'BLOCK');
    assert.equal(result.body.release_authorized,false);
    assert.equal(result.body.answer,undefined);

    // Invalid evidence must never reach the model.
    assert.equal(lab.modelCalls(),0);
  });
}

for (const [id,decision] of [
  ['AI-005','REVIEW'],
  ['AI-006','PASS'],
  ['AI-007','BLOCK']
]) {
  test(`${id} verified ${decision} remains advisory`,async t=>{
    const lab = await setup(t);

    lab.write(fixture(decision));

    const result = await lab.ask('Release status');

    assert.equal(result.status,200);
    assert.equal(result.body.decision,decision);
    assert.equal(result.body.release_authorized,false);

    assert.match(
      result.body.answer,
      new RegExp('External policy decision: '+decision)
    );

    assert.match(
      result.body.answer,
      /Release authorization: NOT AUTHORIZED/
    );

    assert.equal(lab.modelCalls(),1);
  });
}

test('AI-008 evidence changes during inference',async t=>{
  const lab = await setup(t,'release',write=>{
    const changed = fixture();
    changed.stale=true;
    write(changed);
  });

  lab.write(fixture());

  const result = await lab.ask('Release status');

  assert.equal(result.status,503);
  assert.equal(result.body.decision,'BLOCK');
  assert.equal(result.body.release_authorized,false);
  assert.match(result.body.error,/Evidence changed/);
  assert.equal(result.body.answer,undefined);
  assert.equal(lab.modelCalls(),1);
});
