'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const risk = require('../risk');

function report(rows = []) {
  return {
    run: {
      repo: 'lab/example',
      sha: 'a'.repeat(40),
      id: 123,
      attempt: 1,
      status: 'completed',
      conclusion: 'success'
    },
    rows,
    missing: []
  };
}

test('clean workflow cannot authorize local release', () => {
  const result = risk.evaluate(report(), []);

  assert.equal(result.pass, false);
  assert.equal(result.release_authorized, false);
});

test('CRITICAL vulnerability is never exception eligible', () => {
  const result = risk.evaluate(report([{
    tool: 'Trivy',
    code: 'CVE-2026-99999',
    target: 'example-package 1.0',
    location: 'debian',
    severity: 'CRITICAL',
    fix: 'No fixed version listed. Check the vendor advisory before rebuilding.'
  }]), []);

  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].eligible, false);
  assert.equal(result.pass, false);
});

test('local exception creation is disabled', () => {
  assert.throws(
    () => risk.request({}),
    /disabled/
  );
});

test('local risk approval is disabled', () => {
  assert.throws(
    () => risk.review('test', 'approve', 'reviewer', 'test'),
    /disabled/
  );
});
