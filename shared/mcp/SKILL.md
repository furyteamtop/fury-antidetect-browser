---
name: fury
description: Drive Fury, the antidetect browser, on this machine. Open and close browser profiles, warm them up, go to sites, read pages, click and type inside a profile. Use when the person talks about Fury profiles, accounts, warming, or doing something on a site "in profile X".
---

# Fury

Fury keeps browser profiles. Each profile is a separate browser with its own fingerprint, cookies and proxy, usually holding one account on some platform. The person runs Fury on this machine. You drive it through the `fury_*` tools.

## How to work

1. **Find the profile first.** Call `fury_list_profiles`; filter with `tag`, `project` or `query` when the person names a group ("the warm ones", "the DE profiles"). Refer to profiles by the `name` the person sees; pass the `id` or the exact name to other tools.
2. **Open it.** `fury_start_profile` opens a real browser window on the person's screen, through the profile's proxy. Only profiles you opened this way can be driven: one opened from the Fury window has no automation port. If a page tool says so, close it with `fury_stop_profile` and start it again. Pass `background: true` when the person does not need to watch: the window then opens behind their other windows without taking focus, and the page tools work the same. It is still a real window, not headless, and they can switch to it at any time; if they ask to see it, tell them it is in the taskbar.
3. **Look before you act.** `fury_read_page` returns the text and a numbered list of links, buttons, fields, radio buttons and drop-downs, each with its state (`checked`, `selected`, `expanded`, `value`). Use those numbers with `fury_click`, `fury_type` and `fury_scroll`. After a click or a submit the page changes: read it again before using numbers from the old read, and check the state to see whether the click did what you meant. On a busy page, read less: `dialog: true` reads only inside the open dialog, `within` only inside one element, `filter` only the elements whose label contains a word; the numbers stay the same. Use `fury_screenshot` when the layout matters or the text is not enough.
   - **Something the read does not list** (a control drawn without a role, a spot on a canvas): click it by position with `fury_click` `x`, `y`, in pixels of the last `fury_screenshot` (its `width` and `height` say the size).
   - **Text:** `fury_type` adds to what a field holds. To change a filled field, pass `replace: true`; with empty text it clears it.
   - **Keys and scrolling:** `fury_press` sends Enter, Tab, Escape, arrows or a shortcut such as `Cmd+A`; `fury_scroll` turns the wheel over an element or a point, so a panel with its own scroll bar scrolls on its own, and `moved: false` means the end.
   - **Files:** open the site's upload dialog, then `fury_upload` with the full path; `fury_read_page` lists the page's `file_inputs`. If the page shows nothing afterwards, pass the button that opens the file dialog instead (`element`, or `x`,`y`): the files then go to the input the page itself asks for. Only files in the person's home folder can be sent, and only the ones they asked for.
4. **Close what you opened** with `fury_stop_profile` when the task is done, unless the person wants to keep working in it. The profile keeps its cookies.

For several profiles, work through them one at a time: open, do the task, close, next. Opening many at once makes the machine slow.

## Creating and changing profiles

`fury_create_profiles` makes one profile or a batch ("Shop {n}", up to 50). Each gets its own fingerprint seed and, unless the person names a persona, its own machine picked by how common it is; pass `os` to keep them on the person's OS. `fury_list_personas` shows the machines. Give every account its own proxy: save proxies with `fury_add_proxies` (any common format, one per line) or pass `proxy_line`, then `fury_update_profile` to assign them. Profiles sharing one exit are linked by it, so say so if the person asks for a batch on one proxy.

`fury_update_profile` changes the name, tags, stage, proxy or start pages; it never touches the fingerprint. Changing the proxy of a profile that already holds an account moves that account to another address: ask first.

`fury_move_to_trash` moves a profile to Fury's Trash, from which it can be restored. Ask before using it. Nothing here erases a profile for good.

New profiles are created on this machine. To share one with a team, the person sends it to the server from the Fury window.

## Team profiles

If the person works in a team (a Fury team server), `fury_list_profiles` also shows the team's profiles, marked `origin: "team"`. They are reached through the Fury window, so three things must be true: the window is open, it is signed in to the team, and the person has turned on "Let assistants use team profiles" on its AI assistants screen. When one is missing, the list says so in `team_profiles`: tell the person what to do, in those words, rather than saying there are no team profiles.

- `fury_start_profile`, `fury_stop_profile`, the page tools, `fury_warm_up` and `fury_farm_plan` work on team profiles as on local ones. Opening one takes the team's lock, so a colleague cannot open it at the same time; the first open on this machine downloads the profile and can take a minute or two.
- `in_use_on` names the machine where a colleague has it open. It cannot be opened until they close it; do not ask to force it.
- `can_drive: false` means the person's role may not export this profile's cookies. It opens for them, but without automation: the page tools and warming refuse it. Say so instead of retrying.
- **Close what you opened.** Closing a team profile is what sends its cookies back to the team and frees it for colleagues; one left open stays locked to this machine.
- Team profiles are not created, changed or moved to the Trash from here; that is done in the Fury window.
- A farming plan's sessions for team profiles run only while the Fury window is open.

## Warming

`fury_warm_up` visits ordinary sites in each profile with human-like pauses so it collects normal cookies before it is used for an account. It runs in the background and closes each profile at the end by default. Check progress with `fury_warm_status`. Use Fury's default site list unless the person gives one.

For warming over days, `fury_farm_plan` makes a schedule: each day, for the number of days given, every profile opens a few of the sites at random times within the hours (the profile's own timezone) and closes again. Sessions run while Fury's agent runs; a day the computer was off is skipped, not made up. `fury_farm_status` shows days done, sites read and the next session. A profile can be in one plan at a time; plans are paused or removed from the Fury window.

## Rules

- **The proxy is the identity.** Never suggest opening an account profile without its proxy, and never move a profile to another country's proxy on your own: a sudden change of address is what platforms flag.
- **Act like the person would.** No rapid-fire clicking, no opening dozens of pages a minute. If a site shows a captcha, a login challenge or a ban notice, stop and tell the person; do not try to get around it.
- **Ask before anything irreversible** on a site: sending a message, posting, buying, deleting, changing account settings. Reading and navigating need no confirmation.
- **Logins are the person's.** If a site asks for a password or a code, ask the person to type it in the open window themselves.
- The fingerprint (persona, seed) of an existing profile is not changed from here: a profile whose machine changes overnight is the anomaly platforms look for.
- Errors come back as text: read them. "this profile has no proxy" means the person has to add one in Fury, or tick "Let this profile open without a proxy" on the profile's Proxy tab if it holds no account.
