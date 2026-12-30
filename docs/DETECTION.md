# What AutoRecon detects

Measured on 31 December 2026 with the engine 1.5.0, on [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) 20.5.0, a site made vulnerable on purpose. It ran in a local container.

Run `python tests/detection/measure.py --write` to measure again. This file is written by that script.

| | |
|------|------|
| Known problems found | **7 of 11** |
| Wrong findings | **0** |

## Found

| Problem | Shown as |
|------|------|
| Script run by the product search (`/#/search?q=`) | DOM XSS: Code run by the page (param:q) |
| Redirect to any site (`/redirect?to=`) | Open redirect: Redirect controlled by “to” |
| Every site can read the answers (CORS) | CORS: Other sites can read the answers |
| Folder of internal documents open to all (`/ftp`) | Open folder: Anyone can list the files of a folder |
| Internal figures open to all (`/metrics`) | Known vulnerability: Prometheus Metrics - Detect |
| Missing security headers | Security header: 3 missing security headers |
| Site served without encryption | No encryption: Site served without encryption |

## Missed

| Problem | Why |
|------|------|
| SQL injection in the product search (`/rest/products/search?q=`) | Not found on every run: 1 of the last 3 found it. The cause is not known yet |
| SQL injection in the login form (`/rest/user/login`) | The page sends JSON with a script: there is no HTML form to test |
| Folder of keys open to all (`/encryptionkeys`) | No page links to it, and its name is not in the list of names to try |
| Folder of logs open to all (`/support/logs`) | No page links to it, and its name is not in the list of names to try |

## Outside what AutoRecon looks for

Problems that need to understand what the site is for, such as reading the basket of someone else, guessing the answer to a security question or buying a negative quantity. A person has to look for them.

## Checks that did not run in full

- Nuclei (The site stopped answering during this part of the scan, so this check may have missed something)
- Dir bruteforce (Stopped after 120 s: the end of the list was not tried)
