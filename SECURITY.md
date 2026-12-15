# Security policy

## Reporting a vulnerability

**Do not open a public issue for a vulnerability.** Report it privately, by either of these:

1. **GitHub private vulnerability reporting:** use the "Report a vulnerability" button on the [Security tab of this repository](https://github.com/slash-builder/fabric-kit/security/advisories/new). Only the maintainer and you see the report.
2. **Email:** security@slashbuilder.com, for when GitHub's form is not an option for you.

Please include:

* what you found and where (file, function or page);
* the commit of `main` you looked at (`git rev-parse HEAD`) and your operating system;
* steps to reproduce it, or a short proof of concept;
* what you think the impact is, and whether anyone else knows.

## What to expect

You get an **acknowledgement within 7 days**, from a person. Nothing else is promised: this project has one maintainer, no paid support and no fixed fix time. If the report is valid, the reply says what happens next; if it is not, it says why.

## Supported versions

This project is pre-1.0. **Only the latest release and the latest commit of `main` are supported.** Older versions get no fixes; update to the latest release.

## Transport security

Use `wss://`. A plain `ws://` URL is for loopback and local development only.

With no CA pins configured, this SDK will connect over `ws://` to **any** host, and the Hello (including a bearer token, if one is configured) then travels unencrypted and can be read or replayed by anyone on the path. Nothing in the SDK stops you from doing that; today the only guard is the one you apply. When CA pins are present, `ws://` is refused (pins mean TLS), and a pairing payload that carries pins must name a `wss://` endpoint.

This is a known limitation of 0.1.0, not a design goal, and it is listed in the changelog to be tightened (for example by refusing a non-loopback `ws://` unless the caller opts in by name). Behaviour will not change silently: it will arrive with a changelog entry.

## Scope

In scope: the code and the documentation in **this repository**: the Rust crate, including the pairing and roster verification, the sealing and key-wrapping code, sender authentication, the pin store and the hub client (for example a way to make the client accept a forged roster or frame, leak key material, or bypass a pin).

Out of scope: the fabric protocol and the hub (report a protocol problem to [`slash-builder/hearth`](https://github.com/slash-builder/hearth)), the wire types (see [`slashbuilder-message-kit`](https://github.com/slash-builder/message-kit)), any application that uses this crate, and third-party services and software (GitHub, Rust and its packages). A problem there belongs with its owners. If you are not sure where something belongs, report it here, privately.
