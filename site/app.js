'use strict';

const form = document.getElementById('scan-form');
const submitButton = document.getElementById('submit');
const statusMessage = document.getElementById('status');
const results = document.getElementById('results');

function showStatus(message, isError = false) {
  statusMessage.hidden = false;
  statusMessage.classList.toggle('error', isError);
  statusMessage.textContent = message;
}

function addTextElement(parent, tag, text) {
  const element = document.createElement(tag);
  element.textContent = text;
  parent.append(element);
  return element;
}

function renderVulnerability(vulnerability) {
  const card = document.createElement('article');
  card.className = 'result-card';
  const id = vulnerability.id || 'Advisory';
  const heading = addTextElement(card, 'h3', id);
  if (vulnerability.aliases?.length) {
    heading.textContent += ` · ${vulnerability.aliases.slice(0, 3).join(', ')}`;
  }
  addTextElement(card, 'p', vulnerability.summary || 'No summary provided by the advisory.');

  const severity = vulnerability.database_specific?.severity
    || vulnerability.severity?.[0]?.score
    || 'Not specified';
  addTextElement(card, 'p', `Severity: ${severity}`);

  const references = (vulnerability.references || [])
    .filter(reference => typeof reference.url === 'string' && reference.url.startsWith('https://'))
    .slice(0, 3);
  if (references.length) {
    const list = document.createElement('ul');
    for (const reference of references) {
      const item = document.createElement('li');
      const link = document.createElement('a');
      link.href = reference.url;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.textContent = reference.type || 'Advisory reference';
      item.append(link);
      list.append(item);
    }
    card.append(list);
  }
  return card;
}

form.addEventListener('submit', async event => {
  event.preventDefault();
  const packageName = document.getElementById('package').value.trim();
  const ecosystem = document.getElementById('ecosystem').value;
  const version = document.getElementById('version').value.trim();
  if (!packageName) return;

  const query = { package: { name: packageName, ecosystem } };
  if (version) query.version = version;

  submitButton.disabled = true;
  submitButton.textContent = 'Checking…';
  statusMessage.hidden = true;
  results.hidden = true;
  results.replaceChildren();
  showStatus('Looking up published advisories…');

  try {
    const response = await fetch('https://api.osv.dev/v1/query', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(query)
    });
    if (!response.ok) throw new Error(`OSV.dev returned HTTP ${response.status}.`);
    const data = await response.json();
    const vulnerabilities = Array.isArray(data.vulns) ? data.vulns : [];

    statusMessage.hidden = true;
    results.hidden = false;
    const summary = document.createElement('p');
    summary.className = 'summary';
    summary.textContent = vulnerabilities.length
      ? `${vulnerabilities.length} ${vulnerabilities.length === 1 ? 'advisory' : 'advisories'} found for ${packageName}${version ? ` ${version}` : ''}.`
      : `No advisories found for ${packageName}${version ? ` ${version}` : ''} in the OSV database.`;
    results.append(summary);
    for (const vulnerability of vulnerabilities) results.append(renderVulnerability(vulnerability));
  } catch (error) {
    showStatus(`Could not complete the lookup. ${error.message} Check your connection and try again.`, true);
  } finally {
    submitButton.disabled = false;
    submitButton.textContent = 'Check package';
  }
});
