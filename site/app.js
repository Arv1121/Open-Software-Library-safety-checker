'use strict';

const form = document.getElementById('scan-form');
const packageInput = document.getElementById('package');
const ecosystemInput = document.getElementById('ecosystem');
const versionInput = document.getElementById('version');
const submitButton = document.getElementById('submit');
const statusMessage = document.getElementById('status');
const results = document.getElementById('results');
const historyList = document.getElementById('history-list');
const clearHistoryButton = document.getElementById('clear-history');
const historyKey = 'oslc-recent-checks';
const historyLimit = 5;

let lastReport = '';

function showStatus(message, isError = false, isLoading = false) {
  statusMessage.hidden = false;
  statusMessage.classList.toggle('error', isError);
  statusMessage.classList.toggle('loading', isLoading);
  statusMessage.replaceChildren();
  if (isLoading) {
    const spinner = document.createElement('span');
    spinner.className = 'spinner';
    spinner.setAttribute('aria-hidden', 'true');
    statusMessage.append(spinner);
  }
  statusMessage.append(document.createTextNode(message));
}

function addTextElement(parent, tag, text, className) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  element.textContent = text;
  parent.append(element);
  return element;
}

function readHistory() {
  try {
    const saved = localStorage.getItem(historyKey);
    if (!saved) return [];
    const entries = JSON.parse(saved);
    if (!Array.isArray(entries) || entries.some(entry =>
      !entry || typeof entry.package !== 'string' || typeof entry.ecosystem !== 'string'
    )) {
      throw new Error('Stored scan history is invalid.');
    }
    return entries.slice(0, historyLimit);
  } catch {
    showStatus('Saved scan history is unavailable in this browser. You can still check packages.', true);
    return [];
  }
}

function renderHistory() {
  const history = readHistory();
  historyList.replaceChildren();
  clearHistoryButton.hidden = history.length === 0;
  if (history.length === 0) {
    addTextElement(historyList, 'p', 'Your recent package checks will show up here.', 'empty-history');
    return;
  }

  for (const entry of history) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'history-item';
    button.setAttribute('aria-label', `Check ${entry.package}${entry.version ? ` version ${entry.version}` : ''} again`);
    const packageName = addTextElement(button, 'span', entry.package, 'history-package');
    packageName.title = entry.package;
    addTextElement(button, 'span', entry.version ? `${entry.ecosystem} · ${entry.version}` : entry.ecosystem, 'history-meta');
    button.addEventListener('click', () => {
      packageInput.value = entry.package;
      ecosystemInput.value = entry.ecosystem;
      versionInput.value = entry.version || '';
      form.requestSubmit();
    });
    historyList.append(button);
  }
}

function saveHistory(entry) {
  try {
    const history = readHistory().filter(item =>
      !(item.package.toLowerCase() === entry.package.toLowerCase()
        && item.ecosystem === entry.ecosystem
        && (item.version || '') === (entry.version || ''))
    );
    localStorage.setItem(historyKey, JSON.stringify([entry, ...history].slice(0, historyLimit)));
    renderHistory();
  } catch {
    showStatus('The lookup succeeded, but recent history could not be saved in this browser.', true);
  }
}

function severityInfo(vulnerability) {
  const raw = vulnerability.database_specific?.severity
    || vulnerability.severity?.[0]?.score
    || 'Not specified';
  const text = String(raw);
  const upper = text.toUpperCase();
  const numericScore = Number(text);
  let level = 'unspecified';

  if (upper.includes('CRITICAL')) level = 'critical';
  else if (upper.includes('HIGH')) level = 'high';
  else if (upper.includes('MODERATE') || upper.includes('MEDIUM')) level = 'moderate';
  else if (upper.includes('LOW')) level = 'low';
  else if (Number.isFinite(numericScore) && numericScore >= 0 && numericScore <= 10) {
    if (numericScore >= 9) level = 'critical';
    else if (numericScore >= 7) level = 'high';
    else if (numericScore >= 4) level = 'moderate';
    else if (numericScore > 0) level = 'low';
  }

  return { text, level };
}

function fixedVersions(vulnerability) {
  const versions = [];
  for (const affected of vulnerability.affected || []) {
    for (const range of affected.ranges || []) {
      for (const event of range.events || []) {
        if (typeof event.fixed === 'string') versions.push(event.fixed);
      }
    }
  }
  return [...new Set(versions)].slice(0, 5);
}

function renderVulnerability(vulnerability) {
  const card = document.createElement('article');
  card.className = 'result-card';
  const id = vulnerability.id || 'Advisory';
  const title = document.createElement('div');
  title.className = 'result-title';
  addTextElement(title, 'h3', id);

  const severity = severityInfo(vulnerability);
  addTextElement(title, 'span', severity.text, `severity ${severity.level}`);
  card.append(title);
  if (vulnerability.aliases?.length) {
    addTextElement(card, 'p', `Also known as: ${vulnerability.aliases.slice(0, 3).join(', ')}`, 'aliases');
  }
  addTextElement(card, 'p', vulnerability.summary || 'No summary provided by the advisory.');

  const fixed = fixedVersions(vulnerability);
  if (fixed.length) addTextElement(card, 'p', `Fixed in: ${fixed.join(', ')}`);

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

function makeReport(packageName, ecosystem, version, vulnerabilities) {
  const subject = `${packageName}${version ? ` ${version}` : ''} (${ecosystem})`;
  if (vulnerabilities.length === 0) return `OSV.dev check: ${subject}\nNo advisories found.`;
  const lines = vulnerabilities.map(vulnerability => {
    const severity = severityInfo(vulnerability).text;
    return `- ${vulnerability.id || 'Advisory'} [${severity}]: ${vulnerability.summary || 'No summary provided.'}`;
  });
  return `OSV.dev check: ${subject}\n${vulnerabilities.length} ${vulnerabilities.length === 1 ? 'advisory' : 'advisories'} found:\n${lines.join('\n')}`;
}

async function copyReport(button) {
  try {
    await navigator.clipboard.writeText(lastReport);
    button.textContent = 'Copied!';
    window.setTimeout(() => { button.textContent = 'Copy report'; }, 1800);
  } catch {
    showStatus('Could not copy the report. Check clipboard permissions and try again.', true);
  }
}

clearHistoryButton.addEventListener('click', () => {
  try {
    localStorage.removeItem(historyKey);
    renderHistory();
  } catch {
    showStatus('Could not clear recent history in this browser.', true);
  }
});

form.addEventListener('submit', async event => {
  event.preventDefault();
  const packageName = packageInput.value.trim();
  const ecosystem = ecosystemInput.value;
  const version = versionInput.value.trim();
  if (!packageName) {
    packageInput.focus();
    return;
  }

  const query = { package: { name: packageName, ecosystem } };
  if (version) query.version = version;

  submitButton.disabled = true;
  submitButton.querySelector('span').textContent = 'Checking…';
  statusMessage.hidden = true;
  results.hidden = true;
  results.replaceChildren();
  showStatus('Looking up published advisories…', false, true);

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
    const heading = document.createElement('div');
    heading.className = 'results-heading';
    const headingText = document.createElement('div');
    addTextElement(headingText, 'h2', 'Scan results');
    const summaryText = vulnerabilities.length
      ? `${vulnerabilities.length} ${vulnerabilities.length === 1 ? 'advisory' : 'advisories'} found for ${packageName}${version ? ` ${version}` : ''}.`
      : `No advisories found for ${packageName}${version ? ` ${version}` : ''} in the OSV database.`;
    addTextElement(headingText, 'p', summaryText, 'results-summary');
    heading.append(headingText);
    const copyButton = document.createElement('button');
    copyButton.type = 'button';
    copyButton.className = 'copy-button';
    copyButton.textContent = 'Copy report';
    copyButton.addEventListener('click', () => copyReport(copyButton));
    heading.append(copyButton);
    results.append(heading);

    if (vulnerabilities.length) {
      for (const vulnerability of vulnerabilities) results.append(renderVulnerability(vulnerability));
    } else {
      const empty = document.createElement('div');
      empty.className = 'no-results';
      addTextElement(empty, 'strong', 'No known advisories found');
      addTextElement(empty, 'p', 'This package and version have no matching published advisories in OSV.dev.');
      results.append(empty);
    }

    lastReport = makeReport(packageName, ecosystem, version, vulnerabilities);
    saveHistory({ package: packageName, ecosystem, version, checkedAt: new Date().toISOString() });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'An unexpected error occurred.';
    showStatus(`Could not complete the lookup. ${message} Check your connection and try again.`, true);
  } finally {
    submitButton.disabled = false;
    submitButton.querySelector('span').textContent = 'Check package';
  }
});

renderHistory();
