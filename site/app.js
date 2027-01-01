'use strict';

const form = document.getElementById('scan-form');
const packageInput = document.getElementById('package');
const ecosystemInput = document.getElementById('ecosystem');
const versionInput = document.getElementById('version');
const submitButton = document.getElementById('submit');
const exampleButtons = document.querySelectorAll('.example-chip');
const statusMessage = document.getElementById('status');
const results = document.getElementById('results');
const historyList = document.getElementById('history-list');
const clearHistoryButton = document.getElementById('clear-history');
const sbomForm = document.getElementById('sbom-form');
const sbomRepositoryInput = document.getElementById('sbom-repo');
const sbomSubmitButton = document.getElementById('sbom-submit');
const sbomStatus = document.getElementById('sbom-status');
const sbomResults = document.getElementById('sbom-results');
const sbomRepositoryTitle = document.getElementById('sbom-repo-title');
const sbomMeta = document.getElementById('sbom-meta');
const sbomSummary = document.getElementById('sbom-summary');
const sbomFilter = document.getElementById('sbom-filter');
const sbomPackageList = document.getElementById('sbom-package-list');
const sbomCount = document.getElementById('sbom-count');
const sbomEmpty = document.getElementById('sbom-empty');
const sbomPageLabel = document.getElementById('sbom-page');
const sbomPreviousButton = document.getElementById('sbom-previous');
const sbomNextButton = document.getElementById('sbom-next');
const sbomDownloadButton = document.getElementById('sbom-download');
const historyKey = 'oslc-recent-checks';
const historyLimit = 5;
const sbomPageSize = 50;
const sbomPollLimit = 20;

let lastReport = '';
let currentSbom = null;
let currentSbomRepository = '';
let sbomPage = 0;

exampleButtons.forEach(button => {
  button.addEventListener('click', () => {
    packageInput.value = button.dataset.package;
    ecosystemInput.value = button.dataset.ecosystem;
    versionInput.value = '';
    statusMessage.hidden = true;
    results.hidden = true;
    packageInput.focus();
  });
});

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

function showSbomStatus(message, isError = false, isLoading = false) {
  sbomStatus.hidden = false;
  sbomStatus.classList.toggle('error', isError);
  sbomStatus.classList.toggle('loading', isLoading);
  sbomStatus.replaceChildren();
  if (isLoading) {
    const spinner = document.createElement('span');
    spinner.className = 'spinner';
    spinner.setAttribute('aria-hidden', 'true');
    sbomStatus.append(spinner);
  }
  sbomStatus.append(document.createTextNode(message));
}

function parseGitHubRepository(value) {
  const input = value.trim();
  let owner;
  let repository;

  if (input.includes('://')) {
    let url;
    try {
      url = new URL(input);
    } catch {
      throw new Error('Enter a valid GitHub repository URL or owner/repository.');
    }
    if (url.protocol !== 'https:' || url.hostname.toLowerCase() !== 'github.com'
      || url.username || url.password || url.search || url.hash) {
      throw new Error('Use an https://github.com/owner/repository URL.');
    }
    const parts = url.pathname.split('/').filter(Boolean);
    if (parts.length !== 2) throw new Error('Enter only the repository URL, without a subpage.');
    [owner, repository] = parts;
  } else {
    const parts = input.split('/');
    if (parts.length !== 2) throw new Error('Enter a GitHub repository as owner/repository.');
    [owner, repository] = parts;
  }

  repository = repository.replace(/\.git$/i, '');
  if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(owner)
    || !/^[A-Za-z0-9_.-]{1,100}$/.test(repository)
    || repository === '.' || repository === '..') {
    throw new Error('The owner or repository name is not valid.');
  }

  return {
    owner,
    repository,
    name: `${owner}/${repository}`,
    url: `https://github.com/${encodeURIComponent(owner)}/${encodeURIComponent(repository)}`
  };
}

function githubApiError(status, action) {
  if (status === 429) {
    return `GitHub rate-limited the ${action}. Wait a while before trying again.`;
  }
  if (status === 403) {
    return `GitHub denied the ${action}. Check that the repository is public and that its dependency graph is available.`;
  }
  if (status === 404) {
    return 'Repository not found, or GitHub has no dependency graph available for it.';
  }
  return `GitHub returned HTTP ${status} while ${action}.`;
}

async function requestSbomReport(repository) {
  const apiPath = `https://api.github.com/repos/${encodeURIComponent(repository.owner)}/${encodeURIComponent(repository.repository)}/dependency-graph/sbom`;
  const response = await fetch(`${apiPath}/generate-report`, {
    headers: {
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2026-03-10'
    }
  });
  if (!response.ok) throw new Error(githubApiError(response.status, 'requesting the SBOM'));

  const report = await response.json();
  if (typeof report.sbom_url !== 'string') {
    throw new Error('GitHub did not return an SBOM report URL.');
  }

  const reportUrl = new URL(report.sbom_url);
  const expectedPath = `${new URL(apiPath).pathname}/fetch-report/`;
  if (reportUrl.origin !== 'https://api.github.com'
    || !reportUrl.pathname.startsWith(expectedPath) || reportUrl.search || reportUrl.hash) {
    throw new Error('GitHub returned an unexpected SBOM report URL.');
  }

  return reportUrl.href;
}

function sbomRetryDelay(response) {
  const value = Number(response.headers.get('x-poll-interval') || response.headers.get('retry-after'));
  return Number.isFinite(value) && value > 0 ? Math.min(value, 15) * 1000 : 2000;
}

async function fetchSbomReport(reportUrl) {
  for (let attempt = 0; attempt < sbomPollLimit; attempt += 1) {
    const response = await fetch(reportUrl, {
      headers: {
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2026-03-10'
      },
      redirect: 'follow'
    });
    if (response.status === 202) {
      if (attempt === sbomPollLimit - 1) break;
      showSbomStatus('GitHub is preparing the SBOM. Checking again shortly…', false, true);
      await new Promise(resolve => window.setTimeout(resolve, sbomRetryDelay(response)));
      continue;
    }
    if (!response.ok) throw new Error(githubApiError(response.status, 'fetching the SBOM'));

    const data = await response.json();
    if (!data || typeof data.spdxVersion !== 'string' || !Array.isArray(data.packages)
      || data.packages.some(packageInfo => !packageInfo || typeof packageInfo !== 'object')) {
      throw new Error('GitHub returned an invalid SPDX SBOM document.');
    }
    return data;
  }

  throw new Error('GitHub is still preparing this SBOM. Try fetching it again in a little while.');
}

function sbomComponent(packageInfo) {
  const purl = (packageInfo.externalRefs || []).find(reference =>
    reference.referenceType === 'purl' && typeof reference.referenceLocator === 'string'
  )?.referenceLocator || '';
  const type = purl.match(/^pkg:([^/]+)\//i)?.[1] || '';
  const ecosystemNames = {
    cargo: 'Cargo',
    composer: 'Composer',
    golang: 'Go',
    maven: 'Maven',
    npm: 'npm',
    nuget: 'NuGet',
    pypi: 'PyPI',
    rubygems: 'RubyGems'
  };
  const license = [packageInfo.licenseConcluded, packageInfo.licenseDeclared]
    .find(value => typeof value === 'string' && value && value !== 'NOASSERTION');

  return {
    name: typeof packageInfo.name === 'string' && packageInfo.name ? packageInfo.name : 'Unnamed component',
    version: typeof packageInfo.versionInfo === 'string' && packageInfo.versionInfo
      ? packageInfo.versionInfo : '—',
    ecosystem: ecosystemNames[type.toLowerCase()] || (type ? type : '—'),
    license: license || 'Not specified'
  };
}

function renderSbomSummary(components) {
  const ecosystems = new Set(components.map(component => component.ecosystem).filter(value => value !== '—'));
  const identifiedLicenses = components.filter(component => component.license !== 'Not specified').length;
  const stats = [
    [components.length.toLocaleString(), 'Components'],
    [ecosystems.size.toLocaleString(), 'Ecosystems'],
    [identifiedLicenses.toLocaleString(), 'With license data']
  ];
  sbomSummary.replaceChildren();
  for (const [value, label] of stats) {
    const card = document.createElement('div');
    card.className = 'sbom-stat';
    addTextElement(card, 'strong', value);
    addTextElement(card, 'span', label);
    sbomSummary.append(card);
  }
}

function renderSbomPackages() {
  if (!currentSbom) return;
  const query = sbomFilter.value.trim().toLowerCase();
  const filtered = currentSbom.components.filter(component =>
    `${component.name} ${component.version} ${component.ecosystem} ${component.license}`.toLowerCase().includes(query)
  );
  const pageCount = Math.max(1, Math.ceil(filtered.length / sbomPageSize));
  sbomPage = Math.min(sbomPage, pageCount - 1);
  const pageComponents = filtered.slice(sbomPage * sbomPageSize, (sbomPage + 1) * sbomPageSize);

  sbomPackageList.replaceChildren();
  for (const component of pageComponents) {
    const row = document.createElement('tr');
    addTextElement(row, 'td', component.name);
    addTextElement(row, 'td', component.version);
    addTextElement(row, 'td', component.ecosystem);
    addTextElement(row, 'td', component.license);
    sbomPackageList.append(row);
  }

  sbomCount.textContent = `${filtered.length.toLocaleString()} of ${currentSbom.components.length.toLocaleString()} components`;
  sbomPageLabel.textContent = `Page ${sbomPage + 1} of ${pageCount}`;
  sbomPreviousButton.disabled = sbomPage === 0;
  sbomNextButton.disabled = sbomPage >= pageCount - 1;
  sbomEmpty.hidden = filtered.length !== 0;
}

function renderSbom(data, repository) {
  const components = data.packages.map(sbomComponent)
    .sort((left, right) => left.name.localeCompare(right.name, undefined, { numeric: true, sensitivity: 'base' }));
  currentSbom = { data, components };
  currentSbomRepository = repository.name;
  sbomPage = 0;

  const repositoryLink = document.createElement('a');
  repositoryLink.href = repository.url;
  repositoryLink.target = '_blank';
  repositoryLink.rel = 'noopener noreferrer';
  repositoryLink.textContent = repository.name;
  sbomRepositoryTitle.replaceChildren(repositoryLink);
  const created = data.creationInfo?.created ? new Date(data.creationInfo.created) : null;
  const createdLabel = created && !Number.isNaN(created.getTime()) ? ` · Generated ${created.toLocaleString()}` : '';
  sbomMeta.textContent = `${data.spdxVersion}${createdLabel}`;
  renderSbomSummary(components);
  renderSbomPackages();
  sbomResults.hidden = false;
  sbomStatus.hidden = true;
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

sbomForm.addEventListener('submit', async event => {
  event.preventDefault();
  let repository;
  try {
    repository = parseGitHubRepository(sbomRepositoryInput.value);
  } catch (error) {
    showSbomStatus(error.message, true);
    sbomRepositoryInput.focus();
    return;
  }

  sbomResults.hidden = true;
  sbomSubmitButton.disabled = true;
  sbomSubmitButton.textContent = 'Fetching…';
  showSbomStatus('Requesting an SPDX SBOM from GitHub…', false, true);
  try {
    const reportUrl = await requestSbomReport(repository);
    const data = await fetchSbomReport(reportUrl);
    renderSbom(data, repository);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'An unexpected error occurred while fetching the SBOM.';
    showSbomStatus(`${message} Check the repository URL and your connection, then try again.`, true);
  } finally {
    sbomSubmitButton.disabled = false;
    sbomSubmitButton.textContent = 'Fetch SBOM →';
  }
});

sbomFilter.addEventListener('input', () => {
  sbomPage = 0;
  renderSbomPackages();
});

sbomPreviousButton.addEventListener('click', () => {
  if (sbomPage > 0) {
    sbomPage -= 1;
    renderSbomPackages();
  }
});

sbomNextButton.addEventListener('click', () => {
  if (currentSbom && (sbomPage + 1) * sbomPageSize < currentSbom.components.length) {
    sbomPage += 1;
    renderSbomPackages();
  }
});

sbomDownloadButton.addEventListener('click', () => {
  if (!currentSbom) return;
  const file = new Blob([JSON.stringify(currentSbom.data, null, 2)], { type: 'application/json' });
  const fileUrl = URL.createObjectURL(file);
  const download = document.createElement('a');
  download.href = fileUrl;
  download.download = `${currentSbomRepository.replace(/[^A-Za-z0-9_.-]+/g, '-')}.spdx.json`;
  download.click();
  window.setTimeout(() => URL.revokeObjectURL(fileUrl), 0);
});

renderHistory();
