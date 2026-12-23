# Automation

Driving Fury profiles from a script: what the API is, what it deliberately is
not, and four working examples.

## Turning it on

The API is **off**. Not off-by-default-in-a-config — nothing binds a port until
you say so. In the app: Settings, Data, Local API, Turn on (port 35000 unless you
change it). Without the app, start the agent yourself:

```bash
FURY_API_PORT=35000 fury-agent serve
```

A local HTTP port is a way into every logged-in profile on the machine, so it
exists because somebody asked for it and not because they installed something.
`0`, an empty value or a typo all leave it off, which is the direction a
mistake should fail in.

Authentication is one token, in one file, created on first use:

```bash
cat "$HOME/Library/Application Support/Fury/api-token"
```

Mode 0600, and file permissions are the whole authorisation story — the port
listens on 127.0.0.1 only. Send it as `Authorization: Bearer <token>`. The
comparison is constant-time, because an attacker controls one side of it.

## The surface

Fourteen endpoints. Each one is a method the desktop shell calls, or the few of
them the window (or the MCP server) calls in a row for the same job, so the HTTP
surface cannot drift away from what the application does and be separately
wrong.

| | | |
|---|---|---|
| `GET`  | `/v1/status`          | is the agent up, and what does it have |
| `GET`  | `/v1/profiles`        | profiles, with which are running; each row has `origin`, `local` or `team` |
| `GET`  | `/v1/proxies`         | the proxy pool |
| `GET`  | `/v1/personas`        | the persona catalogue |
| `POST` | `/v1/profiles/start`  | `{"id": "...", "cdp": true}` |
| `POST` | `/v1/profiles/stop`   | `{"id": "..."}` |
| `POST` | `/v1/profiles`        | create one or a batch, see below |
| `POST` | `/v1/profiles/update` | `{"id": "...", "name"?, "tags"?, "stage"?, "notes"?, "start_urls"?, "proxy"? or "proxy_line"?}`; only what is given changes |
| `POST` | `/v1/profiles/trash`  | `{"id": "..."}`: into Fury's Trash, restorable from there |
| `GET`  | `/v1/trash`           | what is in the Trash |
| `POST` | `/v1/profiles/purge`  | `{"id": "..."}`: gone for good, browser data included; only a profile already in the Trash, and not while it is open |
| `POST` | `/v1/profiles/extensions` | `{"ids": [...], "path": "..."}` or `"store_id"`, or `"extensions": [...]` |
| `POST` | `/v1/profiles/forget-cookies` | `{"id": "..."}`, `{"ids": [...]}` or `{"all": true}`: after a start failed with the code `err.cookieKeyLost`. The cookies nobody can read are put aside and the profile opens signed out |
| `GET`  | `/v1/templates`       | the batch templates saved in the window |

`start` with `"cdp": true` returns a DevTools endpoint:

```json
{ "ok": true, "data": {
    "pid": 40213,
    "relay_port": 51834,
    "debug_port": 51835,
    "ws_endpoint": "ws://127.0.0.1:51835/devtools/browser/9c1f...",
    "ws": { "puppeteer": "ws://...", "selenium": "ws://..." }
} }
```

The endpoint is under both names because the two libraries people actually use
spell it differently and neither accepts the other's.

### Creating profiles

```json
POST /v1/profiles
{
  "name": "Shop {n}",                 // {n} numbers a batch; one profile keeps the name as given
  "count": 10,                        // 1-500, default 1
  "proxy": "US-1",                    // a saved proxy's id or name, or
  "proxy_line": "socks5://user:pass@host:1080",   // a new one, saved first
  "tags": ["etsy"], "stage": "warming", "notes": "",
  "start_urls": ["https://www.etsy.com/"],
  "languages": ["en-US", "en"], "timezone": "America/Denver",   // absent: follow the exit
  "os": "windows",                    // or "macos"; absent: this computer's OS (best)
  "persona": "...",                   // or one machine from GET /v1/personas for all of them
  "template": "Shops",                // a template from the window; the fields above override it
  "extensions": [
    { "path": "/Users/me/my-extension" },          // an unpacked folder, a .crx or a .zip on this machine
    { "store_id": "ddkjiahejlhfcafbddmgiahcphecmpfh" }   // the Web Store, through each profile's proxy
  ]
}
```

The answer is `{"created": [ids], "machines": [{"id", "name", "persona", "os"}],
"failed": [...], "extensions": [one result per extension: installed ids and
skipped ones with the reason]}`.

**Which machine.** Leave out `os` and `persona` and every profile gets a machine
of this computer's OS (`GET /v1/status` says which, as `host_os`), spread by how
common each one is. That is the right choice almost always: checkers such as
fingerprint.com flag a macOS profile on Windows and a Windows one on a Mac. To
choose anyway, give `os` or one `persona` from `GET /v1/personas`; the answer then
carries a `warning` when the machines are not of this computer's OS. A batch with one
`proxy` shares that exit, and the answer says so: for one exit per account,
create them one at a time, each with its own `proxy_line`.

An extension from a folder keeps one id in every profile: the key in its
manifest, or the one Fury made for it the first time and keeps under its name.
So a wallet or an anti-captcha set up in one profile is the same extension in
the next.

## What it is not

**Creating a profile does not take a fingerprint.** A profile is a persona, a
proxy and a seed that have to agree with each other, and a script that could set
memory, cores or a GPU could build a machine that reports 128 GB with two cores,
which is a *stronger* signal than no spoofing at all. So `POST /v1/profiles`
takes what the window's batch dialog takes: names, a proxy, tags, sites,
languages, a zone, extensions, and at most a machine from the catalogue. The
seed is new for every profile and cannot be given. Machine settings stay in the
window.

**Team profiles are opened, not made, here.** Listing, start and stop reach
them through the Fury window; creating, changing and trashing are for this
machine's profiles. A team profile is created in the window, where the server
and the organisation key are. The window answers while it is open and signed in
to the team, and only after the person turns on "Let assistants use team
profiles" on its AI assistants screen; otherwise `GET /v1/profiles` lists this
machine's profiles alone. A team row is shorter than a local one (no notes, no
proxy address) and says `can_open` and, when a colleague has it open,
`in_use_on`.

**CDP is off unless you ask.** `"cdp": true` opens a debugging port on
localhost; without it there is none. A team server can also forbid it per role,
in which case the request succeeds and returns no endpoint — check for
`ws_endpoint` rather than assuming it.

**Automation is detectable and this does not hide that.** `navigator.webdriver`
is false in Fury, but a page can time `console.debug` and see a driver. Measured
on Fury 150, microseconds per call:

| | `"hello"` | 50-key object | 800-key object |
|---|---|---|---|
| no debugger | 3.0 | 2.8 | 2.8 |
| CDP attached, `Runtime.enable` **not** called | 2.8 | 2.8 | 2.8 |
| CDP attached, `Runtime.enable` called | 8.0 | 14.0 | 25.5 |

Attaching costs nothing; `Runtime.enable` costs 2.7x on a string and more as the
argument grows. Every driver calls it. Real Chrome measures the same, so this
detects a driven browser rather than Fury — which is no comfort if the driven
browser is yours. Run it yourself with
[`tools/detect-suite/cdp-timing.py`](../tools/detect-suite/cdp-timing.py).

If a site matters, drive it slowly and like a person, or do not drive it: `cdp`
is off unless you ask, and a team server can refuse it per role.

## The examples

| | |
|---|---|
| [`api.sh`](api.sh) | The whole API in curl. Start here — it is the shortest path from nothing to a browser you opened from a script. |
| [`playwright_example.py`](playwright_example.py) | `connect_over_cdp`, the usual Python route. |
| [`puppeteer_example.mjs`](puppeteer_example.mjs) | `connect`, the usual Node route. |
| [`rotate.py`](rotate.py) | The thing people actually want: run one job across every profile in a project, one at a time, and never leave a browser open on a failure. |

More, from the project and from the community, are in the
[automation catalogue](automations/README.md), with a template for adding one.

All four take the profile id from the command line, so:

```bash
./api.sh                        # lists profiles and their ids
./api.sh <profile-id>           # starts one, opens a page, stops it
```

## Do not put the token in your script

Read it from the file. It is a bearer token for every account on the machine,
and a script is the thing that gets pasted into an issue.
