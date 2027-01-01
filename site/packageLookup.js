'use strict';

(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.PackageLookup = api;
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  async function query(packageQuery, fetchImpl) {
    const requestFetch = fetchImpl || globalThis.fetch;
    if (typeof requestFetch !== 'function') {
      throw new Error('This browser does not support the Fetch API.');
    }

    const response = await requestFetch('https://api.osv.dev/v1/query', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(packageQuery)
    });
    if (!response.ok) {
      throw new Error(`OSV.dev returned HTTP ${response.status}.`);
    }
    return response.json();
  }

  return { query };
}));
