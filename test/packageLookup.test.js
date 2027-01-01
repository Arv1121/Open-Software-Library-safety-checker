'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { query } = require('../site/packageLookup.js');

test('returns successfully when OSV has no advisory for a package', async () => {
  const fetchMock = async (url, options) => {
    assert.equal(url, 'https://api.osv.dev/v1/query');
    assert.equal(options.method, 'POST');
    assert.deepEqual(JSON.parse(options.body), {
      package: { name: 'safe-example', ecosystem: 'npm' }
    });
    return {
      ok: true,
      status: 200,
      json: async () => ({})
    };
  };

  const result = await query({
    package: { name: 'safe-example', ecosystem: 'npm' }
  }, fetchMock);

  assert.deepEqual(result, {});
});

test('returns advisory results from OSV', async () => {
  const advisory = {
    id: 'GHSA-example',
    summary: 'Example advisory',
    database_specific: { severity: 'HIGH' }
  };
  const fetchMock = async () => ({
    ok: true,
    status: 200,
    json: async () => ({ vulns: [advisory] })
  });

  const result = await query({
    package: { name: 'lodash', ecosystem: 'npm' },
    version: '4.17.20'
  }, fetchMock);

  assert.deepEqual(result, { vulns: [advisory] });
});

test('reports an API error when OSV does not return success', async () => {
  const fetchMock = async () => ({
    ok: false,
    status: 503,
    json: async () => ({})
  });

  await assert.rejects(
    query({
      package: { name: 'requests', ecosystem: 'PyPI' }
    }, fetchMock),
    /OSV\.dev returned HTTP 503/
  );
});
