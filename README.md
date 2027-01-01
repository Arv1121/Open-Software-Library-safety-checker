# Open-Software-Library Safety Checker

A package security lookup for known open-source vulnerabilities.

## GitHub Pages

The public site is deployed from the `site/` directory to
[https://arv1121.github.io/Open-Software-Library-safety-checker/](https://arv1121.github.io/Open-Software-Library-safety-checker/)
when changes are pushed to `main`. It queries the public OSV API directly from
the browser and supports PyPI, npm, Maven, Go, crates.io, NuGet, RubyGems, and
Packagist. Package names and optional versions are sent to OSV.dev. The site
also keeps the five most recent checks in browser-local storage and can copy a
plain-text report of the latest lookup. Its refreshed dark-green security
console design is responsive and includes a live-data visual, accessible scan
states, and advisory severity styling. The SBOM dashboard accepts one public
GitHub repository at a time, requests GitHub's asynchronous SPDX export, and
displays searchable, paginated component, ecosystem, and license details. The
original SPDX JSON can be downloaded from the browser; no GitHub token is
stored or sent.

To preview the Pages site locally, serve the `site/` directory with any static
file server, then open its root page. Pushes to `main` automatically publish
that directory through the GitHub Pages workflow; allow the deployment to
finish before checking the public URL.

Run the dependency-free automated tests with:

```bash
npm test
```

GitHub Pages is static hosting and cannot run the Flask application. The SBOM
dashboard uses GitHub's public REST API and covers only the repository entered
by the visitor; it does not crawl or index all GitHub repositories. The Pages
edition does not include server-backed scan history, license or maintenance
checks, dependency metrics, or package comparisons.

## Run the full Flask app locally

```bash
git clone https://github.com/Arv1121/Open-Software-Library-safety-checker.git
cd Open-Software-Library-safety-checker
pip install -r requirements.txt
python app.py
```

Then open `http://127.0.0.1:5000`.

## Contributing

Contributions are welcome. See the [contribution guide](CONTRIBUTING.md) for
local setup, checks, privacy notes, and how to get started with an issue.
