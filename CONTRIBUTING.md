# Contributing to Consequence Layer

Start with the [credential-free example](README.md#try-it-without-provider-credentials).
If you run it, [share feedback](https://github.com/yuvin-labs/yuvin-consequence-layer/issues/new)
on what you tried, what you expected and where you got stuck. Examples that
use a fake provider are especially helpful when an accepted action and the
observed outcome disagree.

For a bug report, include the release or commit, Python version, operating
system and the smallest synthetic case that reproduces the problem. Use
[private security reporting](SECURITY.md) for suspected vulnerabilities.

For a pull request, explain the behavior you are changing and run the relevant
checks in the [development guide](docs/DEVELOPMENT.md). Keep connector
credentials and customer records out of tests and examples. Follow the
[canonical action lifecycle](docs/ACTION_LIFECYCLE.md) when changing approval,
dispatch or verification behavior.
