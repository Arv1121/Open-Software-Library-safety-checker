# Contributing

Thanks for helping improve the Open-Software-Library Safety Checker. Bug
reports, documentation updates, accessibility fixes, and focused feature
changes are all welcome.

## Find something to work on

- Start with [beginner-friendly issues](https://github.com/Arv1121/Open-Software-Library-safety-checker/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).
- For a large change, open an issue first so we can agree on the scope.

## Run the project locally

### GitHub Pages site

The static site is in `site/`. It does not need a package install:

```bash
python -m http.server 8000 --directory site
```

Open <http://127.0.0.1:8000>.

### Flask application

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000>.

## Check your changes

Run the dependency-free browser package lookup tests:

```bash
npm test
```

At minimum, run the checks relevant to your change:

```bash
node --check site/app.js
python -m compileall -q app.py
git diff --check
```

For UI changes, also exercise the affected flow in a browser at desktop and
mobile widths, including keyboard navigation where applicable. Please say
which checks you ran in your pull request.

## Submit a pull request

1. Fork the repository and create a branch for one focused change.
2. Keep the change small and explain the user impact in the pull request.
3. Include screenshots for visual changes and the checks you ran.
4. Link any related issue, then request review.

## Privacy and security

The Pages site sends package names and optional versions to OSV.dev for
lookups. Its repository SBOM feature requests public data from GitHub. Do not
add credentials or send users' package files to a service without clearly
documenting that behavior. A result with no known advisories is not a guarantee
that a package is safe. For security concerns, follow
[SECURITY.md](SECURITY.md) rather than posting sensitive details in a public
issue.
