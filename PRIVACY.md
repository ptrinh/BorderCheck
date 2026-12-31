# Privacy policy

BorderCheck checks a computer for open doors (exposed ports, plain-text secrets, missing protections) and says how to
close them. This policy covers the BorderCheck program for macOS, Windows and Linux, published by Phil Trinh.

**In short: the publisher receives nothing.** There is no telemetry, no analytics, no advertising and no account.

## Checking a computer yourself

Running `bordercheck` reads settings and files on the computer and prints the result there. It sends nothing.

Three things connect to the internet, only when you run or set them up:

- **`bordercheck full-scan -verify`** asks the providers of the tokens it found (GitHub, OpenAI, Anthropic, Stripe,
  Slack, npm) whether each still works. A token goes only to the provider that issued it, over HTTPS.
- **`bordercheck update`**, and the automatic updates of a copy that reports to an organisation, download releases from
  GitHub, which sees the request as any website does ([GitHub's privacy
  statement](https://docs.github.com/site-policy/privacy-policies/github-privacy-statement)).
- **Reporting to an organisation**, below.

## Reporting to an organisation

If your organisation gives you a link and you run `bordercheck install <link>`, that copy checks the computer every
hour and sends reports to the address your organisation chose, never to the publisher. A report holds:

- your work email, an install ID, the computer's name, operating system and BorderCheck's version;
- each check's result: status, severity, a summary and how to fix it, and whether there are signs of compromise;
- findings you marked as not sensitive, and likely sample keys: their path, name and kind;
- only if your organisation's policy asks: evidence (file paths, ports, program and variable names) and the computer's
  IP addresses.

**The values of secrets are never sent**; at most the last 4 characters of a long provider token, so that you can tell
which one it is. As any web server does, your organisation's server sees the public IP address a report comes from, and
may record it with a rough location derived from it.

Your organisation decides how long it keeps reports and who reads them: ask it to see, correct or delete them.
`bordercheck status` shows what is sent and where; `bordercheck uninstall` stops it.

## What is kept on the computer

A copy that reports keeps its settings, its token, the last results and a log in its own folder, for your user account.
`bordercheck uninstall` removes them. Details: [what is stored and sent](docs/install.md#what-is-sent).

## Children

BorderCheck is a tool for work computers and is not directed at children.

## Changes and contact

Changes to this policy are made in this file, and its history is public. Questions:
[open an issue](https://github.com/ptrinh/BorderCheck/issues), or for something private use
[private reporting](https://github.com/ptrinh/BorderCheck/security/advisories/new).
