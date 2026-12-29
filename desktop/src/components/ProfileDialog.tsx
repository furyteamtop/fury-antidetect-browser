// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

import { useEffect, useMemo, useState, useRef } from "react";
import { useI18n } from "../i18n";
import { spreadPastedProxy } from "../proxyLine";
import { proxyUrl, wgEndpoint } from "../proxyUrl";
import { WireGuardConf } from "./WireGuardConf";
import { MihomoNodeField } from "./MihomoNodeField";
import { SUGGESTED } from "../status";
import { api, type DomainList, type LocalProxy, type MachineOverrides, type MihomoNode, type Persona, type Preview, type Profile, type Project } from "../api";
import { Logins } from "./Logins";
import { countryPrefix } from "../flag";
import { ProfileExtensions } from "./ProfileExtensions";
import { Select } from "./Select";
import { SuggestInput } from "./SuggestInput";

// "Logins" only exists for a profile that has been saved: a login belongs to a
// profile id, and there is no id until the first save. Showing an empty tab on
// a new profile would invite somebody to type a password into something that
// cannot store it yet. "Extensions" waits for the first save for the same
// reason: they go into the profile's folder, which does not exist before it.
const TABS = ["General", "Proxy", "Device", "Machine", "Logins", "Extensions", "Advanced"] as const;
const TAB_KEYS = {
  General: "pd.tabGeneral",
  Proxy: "pd.tabProxy",
  Device: "pd.tabDevice",
  Machine: "pd.tabMachine",
  Logins: "pd.tabLogins",
  Extensions: "pd.tabExtensions",
  Advanced: "pd.tabAdvanced",
} as const;
export type Tab = (typeof TABS)[number];

/** Creating or editing a profile.
 *
 *  The layout is the argument. On the left is what you choose; on the right is
 *  what the browser will actually claim, recomputed as you type. Every
 *  anti-detect browser on the market lets you assemble a fingerprint from
 *  independent dropdowns and never shows you the result — which is how people
 *  end up with a macOS user agent reporting an NVIDIA renderer. That is not a
 *  weaker disguise; it is a signal, because no real machine looks like that.
 *
 *  So the device is chosen as a whole, from measured machines, and the panel on
 *  the right proves what it produced before anything is saved. */
/** Pick a machine the way the bulk path does: at random, but weighted.
 *
 * The list arrives sorted by how common each machine is, and the default used
 * to be `personas[0]` — the most common one. Which sounds right and is the one
 * thing this catalogue exists to prevent: every profile made from this dialog
 * came out on the same Iris Xe, so every account on the machine shared a GPU, a
 * screen, a font list and an audio latency. A separate proxy and a separate
 * canvas seed do not help when the hardware underneath is identical.
 *
 * Weighted rather than uniform, because the crowd is the point in the other
 * direction too: a profile claiming a machine one person in a thousand owns is
 * conspicuous on its own. Common machines come up more often, and no two
 * profiles have to agree.
 *
 * Mirrors catalogue::pick_weighted, including normalising against the
 * catalogue's own total — the weights are shares of the world's computers and
 * sum to well under one, so an un-normalised draw would fall past the end most
 * of the time and always land on the last entry.
 */
/** What Chrome sends for a country's install, most common first. Offered as a
 *  starting point for the languages box — the same strings the exit table in
 *  shared-rs/src/locale.rs produces, so picking one here claims exactly what a
 *  profile following that exit would have claimed. */
const LANGUAGE_SETS = [
  "en-US, en",
  "en-GB, en-US, en",
  "de-DE, de, en-US, en",
  "fr-FR, fr, en-US, en",
  "es-ES, es, en-US, en",
  "es-419, es, en-US, en",
  "it-IT, it, en-US, en",
  "pt-BR, pt, en-US, en",
  "pt-PT, pt, en-US, en",
  "nl-NL, nl, en-US, en",
  "pl-PL, pl, en-US, en",
  "ru-RU, ru, en-US, en",
  "uk-UA, uk, ru, en-US, en",
  "tr-TR, tr, en-US, en",
  "cs-CZ, cs, en-US, en",
  "ro-RO, ro, en-US, en",
  "sv-SE, sv, en-US, en",
  "ja-JP, ja, en-US, en",
  "ko-KR, ko, en-US, en",
  "zh-CN, zh, en-US, en",
];

/** "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)"
 *  is what the page sees; the card's name is what a person picks by. */
function gpuName(renderer: string): string {
  const metal = /Metal Renderer: ([^,]+)/.exec(renderer);
  if (metal) return metal[1];
  const d3d = /^ANGLE \([^,]+, (.+?) (?:Direct3D|\(0x)/.exec(renderer);
  return d3d ? d3d[1] : renderer;
}

function languageName(tag: string, uiLang: string): string {
  try {
    const name = new Intl.DisplayNames([uiLang], { type: "language" }).of(tag);
    return name && name !== tag ? `${tag} — ${name}` : tag;
  } catch {
    return tag;
  }
}

/** Every IANA zone the WebView knows, for the timezone box's suggestions. */
const TIME_ZONES: string[] = (() => {
  try {
    return (Intl as unknown as { supportedValuesOf(k: string): string[] }).supportedValuesOf("timeZone");
  } catch {
    return [];
  }
})();

/** Drops the keys left undefined, so an untouched profile stores `{}`. */
function compact(o: MachineOverrides): MachineOverrides {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as MachineOverrides;
}

/** The OS this computer runs, as a persona's `os` starts: "macOS" or
 *  "Windows"; null elsewhere. Read from the webview, which is WKWebView on a
 *  Mac and WebView2 on Windows, so it names the real machine.
 *
 *  A machine of another OS is caught: on demo.fingerprint.com on 24.10.2026 a
 *  Windows profile on a Mac and a macOS profile on Windows were both flagged as
 *  an anti-detect browser, the same profiles on their own OS were not. So new
 *  profiles get this OS's machines, they come first in the list, and picking
 *  another says why not (catalogue::pick_weighted_on does the same in bulk). */
export function hostOs(): string | null {
  const ua = navigator.userAgent;
  if (/Macintosh|Mac OS X/.test(ua)) return "macOS";
  if (/Windows/.test(ua)) return "Windows";
  return null;
}
const HOST_OS = hostOs();
const osOf = (p: Persona) => p.os.split(" ")[0];
const foreign = (p: Persona) => HOST_OS !== null && osOf(p) !== HOST_OS;

function pickWeighted(list: Persona[]): string | undefined {
  if (list.length === 0) return undefined;
  const total = list.reduce((sum, p) => sum + (p.weight || 0), 0);
  if (total <= 0) return list[0]?.id;
  let cursor = Math.random() * total;
  for (const p of list) {
    cursor -= p.weight || 0;
    if (cursor < 0) return p.id;
  }
  return list[list.length - 1]?.id;
}

export function ProfileDialog({
  projectId,
  teamProjects,
  editing,
  origin,
  canChoose,
  initialTab,
  onClose,
  onSaved,
}: {
  /** Null when Profiles is unfiltered: a new local profile then belongs to
   *  no project, which is a place it can live. It can be filed later. */
  projectId: string | null;
  /** The server's projects this person can see, offered when a new team
   *  profile is made with none open. */
  teamProjects: Project[];
  editing: Profile | null;
  /** Where a NEW profile is made: the open project's world, or the shell's
   *  when no project is open. A team profile has to have a proxy, so the
   *  dialog has to know, to say so before the button. It used to be the
   *  shell's mode alone, and a local project on a shell that was also
   *  connected to a server got the team's rules and the team's proxies
   *  (reported 09.10.2026: "it is not a team profile"). */
  origin: "local" | "team";
  /** No project open and a server connected: either world is a fair answer,
   *  so the person picks it instead of the shell deciding silently. */
  canChoose: boolean;
  /** Where to open: "Proxy" when the launch was refused for having none. */
  initialTab?: Tab;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { t, say } = useI18n();
  // The interface language, for naming languages in it.
  const lang = document.documentElement.lang || "en";
  const [tab, setTab] = useState<Tab>(initialTab ?? "General");
  const [where, setWhere] = useState<"local" | "team">(origin);
  // The world this profile lives in, or will: an existing one keeps its own.
  const target = editing ? editing.origin : where;
  // A team profile has to be filed in a project: the server gives access by
  // project and there is no "no project" there. With none open, Profiles
  // unfiltered, the dialog asks for one. Until 28.10.2026 it sent none and
  // the agent refused it after Create, by which point the proxy typed on the
  // Proxy tab had already been saved to the team; a tester met it right after
  // being made admin, with the whole form filled in.
  const [pickedProject, setPickedProject] = useState(
    teamProjects.length === 1 ? teamProjects[0].id : "",
  );
  const needsProject = !editing && target === "team" && !projectId;
  const fileIn = editing ? editing.project_id : (projectId ?? (needsProject ? pickedProject || null : null));
  const [personas, setPersonas] = useState<Persona[]>([]);
  // The picked machine is chosen at random from twenty-six, so it is usually
  // NOT the one on screen. Selecting a card nobody can see reads as selecting
  // nothing — the list showed six unhighlighted rows while the panel on the
  // right described an RTX 2060 further down.
  const selectedCard = useRef<HTMLButtonElement | null>(null);
  const [proxies, setProxies] = useState<LocalProxy[]>([]);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // Two clicks, not one: the first shows what a new seed costs, the second
  // does it. A confirmation dialog on top of a dialog reads as an error.
  const [reseedArmed, setReseedArmed] = useState(false);
  const [reseeded, setReseeded] = useState<number | null>(null);
  // Off each time the question is asked: it signs the profile out everywhere.
  const [reseedClear, setReseedClear] = useState(false);
  // "configure" edits the fields below and saves a proxy with the profile;
  // "saved" picks one that already exists. AdsPower's split, and it is the
  // right one: the first proxy anyone adds is added while making a profile, and
  // sending them elsewhere to do it loses whatever they had typed.
  const [proxyMode, setProxyMode] = useState<"configure" | "saved">(
    editing?.proxy ? "saved" : "configure",
  );
  const [pxKind, setPxKind] = useState("socks5");
  // What a pasted address answered on, and whether a type button was pressed
  // since — see ProxyForm, which does the same.
  const [pxSniffed, setPxSniffed] = useState<string | null>(null);
  const pxKindTouched = useRef(false);
  const [pxTypedHost, setPxHost] = useState("");
  const [pxTypedPort, setPxPort] = useState("");
  /** A WireGuard proxy's .conf; see ProxyForm. */
  const [pxConf, setPxConf] = useState("");
  const pxWg = pxKind === "wireguard";
  /** A Mihomo node, read from what was pasted; see ProxyForm. */
  const pxMh = pxKind === "mihomo";
  const [pxNode, setPxNode] = useState<MihomoNode | null>(null);
  const pxEndpoint = pxWg ? wgEndpoint(pxConf) : null;
  const pxHost = pxWg ? (pxEndpoint?.host ?? "") : pxMh ? (pxNode?.server ?? "") : pxTypedHost;
  const pxPort = pxWg ? String(pxEndpoint?.port ?? "") : pxMh ? String(pxNode?.port ?? "") : pxTypedPort;
  const [pxUser, setPxUser] = useState("");
  const [pxPass, setPxPass] = useState("");
  const [pxRotate, setPxRotate] = useState("");
  const [pxChecker, setPxChecker] = useState("");
  const [pxCheck, setPxCheck] = useState<{
    ok: boolean; error?: string; ip?: string; country?: string;
    city?: string; timezone?: string; ms?: number; error_code?: string | null; error_detail?: string | null;
    checker_timezone?: string | null;
  } | null>(null);

  const [name, setName] = useState(editing?.name ?? "");
  const [tags, setTags] = useState((editing?.tags ?? []).join(", "));
  const [personaId, setPersonaId] = useState(editing?.persona_id ?? "");
  const chosenPersona = personas.find((p) => p.id === personaId);
  // Every other profile on this computer, for "this machine is taken".
  const [others, setOthers] = useState<Profile[]>([]);
  const usedBy = useMemo(() => {
    const m = new Map<string, string[]>();
    for (const r of others) m.set(r.persona_id, [...(m.get(r.persona_id) ?? []), r.name]);
    return m;
  }, [others]);
  const sharedWith = usedBy.get(personaId) ?? [];
  // The same pool a new profile is given from: this computer's OS, not taken.
  const unused = personas.filter((p) => !foreign(p) && !usedBy.has(p.id) && p.id !== personaId);
  const [proxyId, setProxyId] = useState(editing?.proxy?.id ?? "");
  /** Permission for THIS profile to open with none. Off unless it was already
   *  on: the refusal is the default and stays the default. */
  const [allowNoProxy, setAllowNoProxy] = useState(editing?.allow_no_proxy ?? false);
  // Empty means "follow the proxy's exit", which is what the agent resolves at
  // launch. Pre-filling Europe/Berlin made every profile ever created claim
  // Berlin — including the ones going out through São Paulo — and made the
  // follow-the-exit path unreachable, because the field was never empty.
  const [timezone, setTimezone] = useState(editing?.timezone ?? "");
  const [languages, setLanguages] = useState((editing?.languages ?? []).join(", "));
  // Machine fields pinned by hand. Each key absent means "as the persona has
  // it"; the whole is validated with the persona by the preview, the save and
  // the launch alike.
  const [overrides, setOverrides] = useState<MachineOverrides>(editing?.overrides ?? {});
  const setOv = (patch: Partial<MachineOverrides>) => setOverrides((o) => compact({ ...o, ...patch }));
  // Typed as text and parsed, so a half-typed "52.5" is not thrown away while
  // it is being written. Only a whole pair reaches the overrides.
  const [geoText, setGeoText] = useState(
    editing?.overrides?.geolocation
      ? `${editing.overrides.geolocation.latitude}, ${editing.overrides.geolocation.longitude}`
      : "",
  );
  const geoParsed = (() => {
    const m = /^\s*(-?\d+(?:\.\d+)?)\s*[,; ]\s*(-?\d+(?:\.\d+)?)\s*$/.exec(geoText);
    return m ? { latitude: Number(m[1]), longitude: Number(m[2]) } : null;
  })();
  const geoBad = geoText.trim() !== "" && geoParsed === null;
  useEffect(() => {
    setOv({ geolocation: geoParsed ?? undefined });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [geoText]);
  // A team profile's machine is fixed on the server; the picker is shown but
  // not live, rather than live and silently not saved.
  const machineLocked = editing?.origin === "team" || editing?.origin === "shared";
  // From the row. Both used to start empty and be saved empty: an edit that
  // touched only the name erased the notes and the start URLs.
  const [startUrls, setStartUrls] = useState((editing?.start_urls ?? []).join("\n"));
  const [notes, setNotes] = useState(editing?.notes ?? "");
  const [status, setStatus] = useState(editing?.status ?? "");
  // Domain lists the relay applies to this profile. Local profiles only — a
  // team profile's record lives on the server, which does not carry them.
  const [lists, setLists] = useState<DomainList[]>([]);
  const [blocklists, setBlocklists] = useState<string[]>(editing?.blocklists ?? []);

  useEffect(() => {
    // The other profiles on this computer, for which machines are taken
    // (issue #40): two profiles from one machine report the same screen, GPU,
    // cores and memory, and nothing on screen said so. A failed list costs the
    // marks, not the dialog.
    void Promise.all([api.personas(), api.profiles().catch(() => [] as Profile[])]).then(([p, rows]) => {
      setPersonas(p);
      setOthers(rows.filter((r) => r.id !== editing?.id));
      // A new profile gets a machine no other profile has, while one is left:
      // one machine per profile by default.
      const taken = new Set(rows.filter((r) => r.id !== editing?.id).map((r) => r.persona_id));
      const here = p.filter((x) => !foreign(x));
      const pool = here.length ? here : p;
      const fresh = pool.filter((x) => !taken.has(x.id));
      setPersonaId((current) => current || pickWeighted(fresh.length ? fresh : pool) || "");
    });
    void api.blocklists().then(setLists).catch(() => setLists([]));
  }, []);

  // That world's proxies. A borrowed profile ("shared") keeps the old
  // behaviour, the shell's own list.
  useEffect(() => {
    void api.proxies(target === "shared" ? undefined : target).then(setProxies);
  }, [target]);

  // Recomputed on every change rather than on a "preview" button: a value you
  // have to ask for is a value nobody looks at.
  useEffect(() => {
    if (!personaId) return;
    let cancelled = false;
    void api
      .preview({
        persona_id: personaId,
        fp_seed: editing?.fp_seed ?? 0,
        is_new: !editing,
        // An empty field follows the exit, and the preview has to say what the
        // launch will claim rather than what the field contains. When the proxy
        // has been checked, that is its zone.
        timezone: timezone.trim() || pxCheck?.timezone || null,
        languages: languages.trim() ? splitList(languages) : null,
        overrides,
      })
      .then((p) => !cancelled && setPreview(p))
      .catch(() => !cancelled && setPreview(null));
    return () => {
      cancelled = true;
    };
  }, [personaId, timezone, languages, overrides, pxCheck?.timezone, editing?.fp_seed]);

  useEffect(() => {
    // `nearest` rather than `center`: it scrolls the list only when the card is
    // actually out of view, so opening the tab on an already-visible choice
    // does not jump.
    selectedCard.current?.scrollIntoView({ block: "nearest" });
  }, [personas.length, personaId, tab]);

  const problems = preview?.problems ?? [];

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      // A proxy typed inline is saved first, so the profile can point at it.
      let useProxyId = proxyId;
      if (proxyMode === "configure" && pxComplete) {
        const saved = await api.saveProxy({
          id: "",
          name: (pxMh && pxNode?.name) || `${pxHost.trim()}:${pxPort}`,
          kind: pxKind,
          host: pxHost.trim(),
          port: Number(pxPort),
          username: pxWg || pxMh ? null : (pxUser || null),
          password: pxWg ? pxConf : pxMh ? (pxNode?.node ?? null) : (pxPass || null),
          last_country: pxCheck?.country ?? null,
          last_ip: pxCheck?.ip ?? null,
          rotate_url: pxWg || pxMh ? null : (pxRotate.trim() || null),
          checker_url: pxChecker.trim() || null,
        }, target === "shared" ? undefined : target);
        useProxyId = saved.id;
      }

      await api.saveProfile({
        id: editing?.id ?? "",
        // An existing profile keeps where it is filed; only a new one takes
        // the project currently being viewed. Editing a profile from the flat
        // list would otherwise move it out of its project.
        project_id: fileIn,
        name: name.trim() || "Untitled",
        notes,
        status: status.trim(),
        tags: splitList(tags),
        persona_id: personaId,
        // Zero means "assign one": the seed is generated once, on creation, and
        // never moves afterwards. Changing it would give a warmed account a
        // different fingerprint, which is the one thing it must never do.
        fp_seed: editing?.fp_seed ?? 0,
        // The id, not a copy of the proxy. Sending `{proxy: {id}}` was refused
        // with `missing field \`name\`` — serde wants the whole struct and
        // upsert_profile reads nothing from it but the id — so saving a profile
        // with a proxy from this dialog had never worked, and the error named a
        // field the person had already filled in on another tab.
        proxy_id: useProxyId || null,
        timezone: timezone.trim() || null,
        languages: languages.trim() ? splitList(languages) : null,
        overrides,
        start_urls: splitList(startUrls, "\n"),
        // Only ever true for a profile that has no proxy. Leaving a stale
        // permission on a profile that was later given one would be a switch
        // nobody can see, waiting for the day the proxy is removed again.
        allow_no_proxy: !useProxyId && allowNoProxy,
        blocklists,
        last_opened_at: null,
      },
      // Where to save it. An existing profile goes back where it came from --
      // with both worlds in one list, the shell's mode no longer says which.
      // A new one goes where the dialog says, never to the shell's default.
      editing?.origin ?? where);
      onSaved();
    } catch (e) {
      setError(say(e));
    } finally {
      setBusy(false);
    }
  };

  const pxComplete = pxHost.trim() !== "" && Number(pxPort) > 0;
  // A team profile goes out through a proxy, always: the server refuses one
  // without, because launching it would send a colleague's traffic from their
  // own address. Said here, under the fields, with the button off, rather than
  // as an error after Create -- which is where it was said until 21.09.2026,
  // in English, to somebody whose interface was in Russian.
  const needsProxy = target === "team";
  const hasProxy = proxyMode === "saved" ? proxyId !== "" : pxComplete;

  // Offered in both proxy modes. It lived under "saved" with "none" picked,
  // and a profile with no proxy opens on "configure", so the one place an
  // operator would look showed the address fields and nothing else. A tester
  // searched for it there and reported it missing (08.10.2026).
  const noProxyChoice = (
    <div style={{ marginTop: "var(--s-1)" }}>
      {/* The refusal used to be absolute, which made the
          application useless for the cases with no account
          to protect: reading documentation, testing a
          fingerprint, filling a profile in before its proxy
          has been bought. It is a per-profile permission
          rather than a setting because a throwaway profile
          and a warmed account must not share a switch. */}
      <label className="row" style={{ alignItems: "flex-start" }}>
        <input
          type="checkbox"
          style={{ width: 14, height: 14, accentColor: "var(--accent)", marginTop: 3 }}
          checked={allowNoProxy}
          onChange={(e) => setAllowNoProxy(e.target.checked)}
        />
        <span>{t("pd.allowNoProxy")}</span>
      </label>
      <p className={allowNoProxy ? "hint warn" : "hint"}>
        {allowNoProxy ? t("pd.allowNoProxyOn") : t("pd.proxyRequired")}
      </p>
    </div>
  );

  // DB-IP and ipinfo.io put the exit on different clocks (05.12.2026: a
  // Psychz address in Virginia by one, Utah by the other). Sites read either,
  // so both are offered and one click pins the profile to it. Shown on the
  // proxy tab, where the check runs, and under the zone field, where it lands.
  const zoneChoice = pxCheck?.ok && pxCheck.timezone && pxCheck.checker_timezone ? (() => {
    const db = pxCheck.timezone!;
    const checker = pxCheck.checker_timezone!;
    // An empty field follows the exit, which is the database's zone.
    const current = timezone.trim() || db;
    const pick = (source: string, zone: string) => (
      <button
        type="button"
        className="linky"
        style={{ fontSize: 12, fontWeight: current === zone ? 600 : undefined }}
        aria-pressed={current === zone}
        onClick={() => setTimezone(zone)}
      >
        {current === zone ? "✓ " : ""}{source}: {zone}
      </button>
    );
    return (
      <p className="hint">
        {t("px.zonesDiffer", { db, checker })}{" "}
        {pick("DB-IP", db)}{" · "}{pick("ipinfo.io", checker)}
      </p>
    );
  })() : null;

  const pxUrl = () => proxyUrl(pxKind, pxHost, pxPort, pxUser, pxWg ? pxConf : pxMh ? (pxNode?.node ?? "") : pxPass);

  return (
    <div className="scrim" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal" role="dialog" aria-modal="true">
        <div className="modalHead">
          <h2>{editing ? t("pd.edit") : t("pd.new")}</h2>
        </div>

        <div className="tabs" role="tablist">
          {TABS.map((tb) => (
            <button
              key={tb}
              className="tab"
              role="tab"
              aria-selected={tb === tab}
              onClick={() => setTab(tb)}
            >
              {t(TAB_KEYS[tb])}
            </button>
          ))}
        </div>

        <div className="modalBody">
          <div className={tab === "Device" ? "form fill" : "form"}>
            {tab === "General" && (
              <>
                {!editing && canChoose && (
                  <div className="field">
                    <label>{t("pd.where")}</label>
                    <div>
                      <div className="segmented">
                        <button
                          aria-pressed={where === "local"}
                          onClick={() => {
                            setWhere("local");
                            setProxyId("");
                          }}
                        >
                          {t("pd.whereLocal")}
                        </button>
                        <button
                          aria-pressed={where === "team"}
                          onClick={() => {
                            setWhere("team");
                            setProxyId("");
                          }}
                        >
                          {t("pd.whereTeam")}
                        </button>
                      </div>
                      <p className="hint">{where === "local" ? t("pd.whereLocalHint") : t("pd.whereTeamHint")}</p>
                    </div>
                  </div>
                )}
                {needsProject && (
                  <div className="field">
                    <label>{t("pd.project")}</label>
                    <div>
                      {teamProjects.length > 0 ? (
                        <Select value={pickedProject} onChange={(e) => setPickedProject(e.target.value)}>
                          <option value="" disabled>{t("pd.projectPick")}</option>
                          {teamProjects.map((p) => (
                            <option key={p.id} value={p.id}>{p.name}</option>
                          ))}
                        </Select>
                      ) : null}
                      <p className="hint">{teamProjects.length > 0 ? t("pd.projectHint") : t("pd.noTeamProjects")}</p>
                    </div>
                  </div>
                )}
                <div className="field">
                  <label htmlFor="p-name">{t("pd.name")}</label>
                  <div>
                    <input
                      id="p-name"
                      value={name}
                      autoFocus
                      placeholder="Shop DE"
                      onChange={(e) => setName(e.target.value)}
                    />
                  </div>
                </div>
                <div className="field">
                  <label htmlFor="p-status">{t("pd.status")}</label>
                  <div>
                    <SuggestInput
                      id="p-status"
                      value={status}
                      placeholder={t("pd.statusPlaceholder")}
                      onChange={setStatus}
                      suggestions={SUGGESTED.map((s) => ({ value: s, label: t(`status.${s}`) }))}
                    />
                    <p className="hint">{t("pd.statusHint")}</p>
                  </div>
                </div>
                <div className="field">
                  <label htmlFor="p-tags">{t("pd.tags")}</label>
                  <div>
                    <input
                      id="p-tags"
                      value={tags}
                      placeholder="de, marketplace"
                      onChange={(e) => setTags(e.target.value)}
                    />
                    <p className="hint">{t("pd.tagsHint")}</p>
                  </div>
                </div>
                <div className="field">
                  <label htmlFor="p-urls">{t("pd.startUrls")}</label>
                  <div>
                    <textarea
                      id="p-urls"
                      rows={3}
                      value={startUrls}
                      placeholder={"https://example.com\nhttps://another.example"}
                      onChange={(e) => setStartUrls(e.target.value)}
                    />
                    <p className="hint">{t("pd.startUrlsHint")}</p>
                  </div>
                </div>
                {lists.length > 0 && (
                  <div className="field">
                    <label>{t("pd.domainLists")}</label>
                    <div>
                      {lists.map((l) => (
                        <label key={l.name} className="row" style={{ marginBottom: "var(--s-1)" }}>
                          <input
                            type="checkbox"
                            style={{ width: 14, height: 14, accentColor: "var(--accent)" }}
                            // A @local list applies to every profile on
                            // this machine (load_local_lists in the agent):
                            // shown ticked, not offered as a choice.
                            checked={l.local || blocklists.includes(l.name)}
                            disabled={l.local}
                            onChange={(e) =>
                              setBlocklists((cur) =>
                                e.target.checked ? [...cur, l.name] : cur.filter((n) => n !== l.name),
                              )
                            }
                          />
                          {l.name}
                          <span className="muted small">
                            {l.local ? t("pd.listLocal", { n: l.domains }) : l.allow_only ? t("pd.listAllowOnly", { n: l.domains }) : t("pd.listBlocks", { n: l.domains })}
                          </span>
                        </label>
                      ))}
                      <p className="hint">{t("pd.domainListsHint")}</p>
                    </div>
                  </div>
                )}
                <div className="field">
                  <label htmlFor="p-notes">{t("pd.notes")}</label>
                  <div>
                    <textarea
                      id="p-notes"
                      rows={3}
                      value={notes}
                      onChange={(e) => setNotes(e.target.value)}
                    />
                  </div>
                </div>
              </>
            )}

            {tab === "Logins" && (
              <div className="field">
                <div />
                <div>
                  {editing?.id ? (
                    <Logins profileId={editing.id} origin={editing.origin} />
                  ) : (
                    <p className="hint">{t("pd.loginsAfterSave")}</p>
                  )}
                </div>
              </div>
            )}

            {tab === "Extensions" &&
              (editing?.id ? (
                <ProfileExtensions profile={editing} />
              ) : (
                <div className="field">
                  <div />
                  <p className="hint">{t("pd.extAfterSave")}</p>
                </div>
              ))}

            {tab === "Proxy" && (
              <>
                <div className="field">
                  <label>{t("pd.proxy")}</label>
                  <div className="segmented">
                    <button
                      aria-pressed={proxyMode === "configure"}
                      onClick={() => setProxyMode("configure")}
                    >
                      {t("px.configure")}
                    </button>
                    <button
                      aria-pressed={proxyMode === "saved"}
                      onClick={() => setProxyMode("saved")}
                    >
                      {t("px.saved")}
                    </button>
                  </div>
                </div>

                {proxyMode === "saved" ? (
                  <div className="field">
                    <label htmlFor="p-proxy">{t("px.saved")}</label>
                    <div>
                      <Select
                        id="p-proxy"
                        value={proxyId}
                        onChange={(e) => setProxyId(e.target.value)}
                        searchable
                        searchPlaceholder={t("px.searchSaved")}
                        emptySearchText={t("cmd.nothing")}
                      >
                        <option value="">{t("pd.proxyNone")}</option>
                        {proxies.map((p) => (
                          <option key={p.id} value={p.id}>
                            {countryPrefix(p.last_country)}{p.name} · {p.kind}://{p.host}:{p.port}
                          </option>
                        ))}
                      </Select>
                      {!proxyId && !needsProxy && noProxyChoice}
                      {!proxyId && needsProxy && <p className="hint">{t("pd.proxyRequired")}</p>}
                    </div>
                  </div>
                ) : (
                  <>
                    <div className="field">
                      <label>{t("px.type")}</label>
                      <div className="segmented">
                        {["socks5", "http", "https", "wireguard", "mihomo"].map((k) => (
                          <button key={k} aria-pressed={pxKind === k}
                            onClick={() => { setPxKind(k); pxKindTouched.current = true; setPxSniffed(null); }}>
                            {k}
                          </button>
                        ))}
                      </div>
                      {pxSniffed && <div className="hint">{t("px.kindSniffed", { kind: pxSniffed })}</div>}
                    </div>

                    <div className="field">
                      <label htmlFor={pxWg ? "px-conf" : pxMh ? "px-node" : "px-host"}>{pxWg ? t("px.wgConf") : pxMh ? t("mh.node") : t("px.address")}</label>
                      <div>
                        {pxWg && <WireGuardConf id="px-conf" value={pxConf} onChange={setPxConf} />}
                        {pxMh && <MihomoNodeField id="px-node" initial="" onNode={setPxNode} />}
                        <div className="row" style={pxWg || pxMh ? { marginTop: "var(--s-2)" } : undefined}>
                          {!pxWg && !pxMh && <>
                          <input
                            id="px-host"
                            value={pxHost}
                            placeholder="exit.provider.net"
                            onChange={(e) => setPxHost(e.target.value)}
                            onPaste={spreadPastedProxy((p) => {
                              pxKindTouched.current = false;
                              setPxSniffed(null);
                              setPxHost(p.host);
                              if (p.port) setPxPort(p.port);
                              if (p.kind) setPxKind(p.kind);
                              if (p.username !== undefined) setPxUser(p.username);
                              if (p.password !== undefined) setPxPass(p.password);
                            }, (k) => {
                              if (pxKindTouched.current) return;
                              setPxKind(k);
                              setPxSniffed(k);
                            })}
                          />
                          <input
                            style={{ width: 92 }}
                            value={pxPort}
                            placeholder="1080"
                            inputMode="numeric"
                            onChange={(e) => setPxPort(e.target.value.replace(/\D/g, ""))}
                          />
                          </>}
                          <button
                            style={{ whiteSpace: "nowrap" }}
                            disabled={busy || !pxComplete}
                            onClick={async () => {
                              setBusy(true);
                              setPxCheck(null);
                              try {
                                // The inline fields, which carry a typed password — so the URL is
                                // complete and there is no stored proxy to open.
                                setPxCheck(await api.checkProxy(pxUrl(), pxChecker));
                              } finally {
                                setBusy(false);
                              }
                            }}
                          >
                            {busy ? t("px.checking") : t("px.checkButton")}
                          </button>
                        </div>
                        {needsProxy && !pxComplete && (
                          <p className="hint">{t("pd.proxyRequired")}</p>
                        )}
                        {!needsProxy && !pxComplete && noProxyChoice}
                        {pxCheck && (
                          <div
                            className={pxCheck.ok ? "verdict good" : "verdict bad"}
                            style={{ marginTop: "var(--s-2)" }}
                          >
                            {pxCheck.ok
                              ? [pxCheck.ip, pxCheck.country, pxCheck.city, pxCheck.timezone]
                                  .filter(Boolean)
                                  .join(" · ")
                              : say({ code: pxCheck.error_code ? `pxc.${pxCheck.error_code}` : null, message: pxCheck.error, vars: { why: pxCheck.error_detail ?? "" } })}
                          </div>
                        )}
                        {/* The exit's zone is what the profile has to agree
                            with, so the check offers it rather than leaving the
                            operator to copy it across two tabs. */}
                        {zoneChoice}
                        {pxCheck?.ok && pxCheck.timezone && timezone && pxCheck.timezone !== timezone && !pxCheck.checker_timezone && (
                          <p className="hint">
                            {t("px.setTimezone", { tz: pxCheck.timezone })}{" "}
                            <button
                              className="linky"
                              style={{ fontSize: 12 }}
                              onClick={() => setTimezone(pxCheck.timezone!)}
                            >
                              →
                            </button>
                          </p>
                        )}
                      </div>
                    </div>

                    {!pxWg && !pxMh && <div className="field">
                      <label htmlFor="px-user">{t("px.credentials")}</label>
                      <div className="row">
                        <input
                          id="px-user"
                          value={pxUser}
                          placeholder={t("px.user")}
                          autoComplete="off"
                          onChange={(e) => setPxUser(e.target.value)}
                        />
                        <input
                          value={pxPass}
                          placeholder={t("px.password")}
                          type="password"
                          autoComplete="off"
                          onChange={(e) => setPxPass(e.target.value)}
                        />
                      </div>
                    </div>}

                    {!pxWg && !pxMh && <div className="field">
                      <label htmlFor="px-rotate">{t("px.rotate")}</label>
                      <div>
                        <input
                          id="px-rotate"
                          value={pxRotate}
                          placeholder="https://provider.example/rotate?key=…"
                          autoComplete="off"
                          onChange={(e) => setPxRotate(e.target.value)}
                        />
                        <p className="hint">{t("px.rotateHint")}</p>
                      </div>
                    </div>}

                    <div className="field">
                      <label htmlFor="px-checker">{t("px.checker")}</label>
                      <div>
                        <input
                          id="px-checker"
                          value={pxChecker}
                          placeholder={t("px.checkerDefault")}
                          autoComplete="off"
                          onChange={(e) => setPxChecker(e.target.value)}
                        />
                        <p className="hint">{t("px.checkerHint")}</p>
                      </div>
                    </div>
                  </>
                )}
              </>
            )}

            {tab === "Device" && (
              <>
                <div className="field grow">
                  <label>{t("pd.machine")}</label>
                  <div className="personaList">
                    {/* Machines of one's own above the catalogue, under their
                        own heading: mixed in by share, a capture sank to the
                        bottom of fourteen others and a tester asked for a list
                        of his own (13.10.2026). */}
                    {[
                      { own: true, title: t("pd.ownMachines") },
                      { own: false, title: t("pd.catalogue") },
                    ].map((g) => {
                      // This computer's OS first; the rest keep their order.
                      const list = personas
                        .filter((p) => !!p.own === g.own)
                        .sort((x, y) => Number(foreign(x)) - Number(foreign(y)));
                      if (list.length === 0) return null;
                      return (
                        <div key={String(g.own)}>
                          {personas.some((p) => p.own) && (
                            <div className="muted small personaGroup">{g.title}</div>
                          )}
                          {list.map((p) => (
                            <button
                              key={p.id}
                              ref={p.id === personaId ? selectedCard : undefined}
                              className="personaCard"
                              aria-pressed={p.id === personaId}
                              disabled={machineLocked && p.id !== personaId}
                              onClick={() => {
                                // Another OS takes a different list of screens and
                                // GPUs; a pinned one from the old list would only be
                                // refused, so it goes with the machine it came from.
                                const was = personas.find((x) => x.id === personaId)?.os.split(" ")[0];
                                if (was && was !== p.os.split(" ")[0]) setOv({ gpu: undefined, screen: undefined });
                                setPersonaId(p.id);
                              }}
                            >
                              <div
                                className="name"
                                title={osOf(p) === "Android" ? undefined : t("pd.ovScreenBase", { size: p.screen })}
                              >
                                {p.os} · {p.screen}
                              </div>
                              <div className="muted small sub">
                                <span className="gpu">{p.gpu}</span>
                                <span className="share">
                                  {/* A machine of one's own has no share of anything:
                                      its weight is a placeholder, not a census. */}
                                  {p.own
                                    ? t("pd.captured")
                                    : t("pd.share", { pct: (p.weight * 100).toFixed(1) })}
                                  {p.source === "measured" ? ` · ${t("pd.measured")}` : ""}
                                  {foreign(p) && <span className="otherOs">{` · ${t("pd.otherOs")}`}</span>}
                                  {usedBy.has(p.id) && (
                                    <span className="inUse" title={usedBy.get(p.id)!.join(", ")}>
                                      {` · ${t("pd.inUse", { n: usedBy.get(p.id)!.length })}`}
                                    </span>
                                  )}
                                </span>
                              </div>
                            </button>
                          ))}
                        </div>
                      );
                    })}
                    <p className="hint">
                      {machineLocked ? t("pd.machineLockedTeam") : t("pd.machineHint")}
                    </p>
                  </div>
                </div>
                {editing && editing.origin !== "team" && (
                  <div className="field" style={{ marginTop: "var(--s-4)" }}>
                    <label>{t("pd.seed")}</label>
                    <div>
                      <p className="hint">{t("pd.seedHint")}</p>
                      {!reseedArmed ? (
                        <button className="ghost" disabled={busy || editing.running} title={editing.running ? t("row.closeFirst") : undefined}
                          onClick={() => { setReseedClear(false); setReseedArmed(true); }}>
                          {t("pd.reseed")}
                        </button>
                      ) : (
                        <div className="verdict bad">
                          <div>{t("pd.reseedWarn")}</div>
                          <label className="row" style={{ marginTop: "var(--s-2)", alignItems: "flex-start" }}>
                            <input type="checkbox" checked={reseedClear} disabled={busy}
                              onChange={(e) => setReseedClear(e.target.checked)} />
                            <span>{t("pd.reseedClear")}</span>
                          </label>
                          <div className="row" style={{ marginTop: "var(--s-2)" }}>
                            <button className="danger" disabled={busy}
                              onClick={async () => {
                                setBusy(true);
                                setError(null);
                                try {
                                  const r = await api.reseedProfile(editing.id, editing.origin, reseedClear);
                                  setReseeded(r.fp_seed);
                                  setReseedArmed(false);
                                  // The preview reads the seed from `editing`; a
                                  // re-roll is a new noise stream, so re-fetch.
                                  editing.fp_seed = r.fp_seed;
                                } catch (e) {
                                  setError(say(e));
                                } finally {
                                  setBusy(false);
                                }
                              }}>
                              {t("pd.reseedConfirm")}
                            </button>
                            <button className="ghost" onClick={() => setReseedArmed(false)}>{t("ui.cancel")}</button>
                          </div>
                        </div>
                      )}
                      {reseeded !== null && <p className="hint">{t("pd.reseeded")}</p>}
                    </div>
                  </div>
                )}
              </>
            )}

            {tab === "Machine" && (
              <>
                <p className="hint" style={{ marginTop: 0 }}>{t("pd.msIntro")}</p>
                <div className="field">
                  <label htmlFor="p-lang">{t("pd.languages")}</label>
                  <div>
                    <input
                      id="p-lang"
                      value={languages}
                      placeholder={t("pd.followExit")}
                      onChange={(e) => setLanguages(e.target.value)}
                    />
                    <Select
                      value=""
                      style={{ marginTop: "var(--s-2)" }}
                      onChange={(e) => e.target.value && setLanguages(e.target.value)}
                    >
                      <option value="">{t("pd.langPresets")}</option>
                      {LANGUAGE_SETS.map((l) => (
                        <option key={l} value={l}>{languageName(l.split(",")[0], lang)} · {l}</option>
                      ))}
                    </Select>
                    <p className="hint">{t("pd.languagesHint")}</p>
                  </div>
                </div>
                <div className="field">
                  <label htmlFor="p-ui">{t("pd.uiLocale")}</label>
                  <div>
                    <Select
                      id="p-ui"
                      value={overrides.ui_locale ?? ""}
                      onChange={(e) => setOv({ ui_locale: e.target.value || undefined })}
                    >
                      <option value="">
                        {t("pd.asMachine", { v: preview && !overrides.ui_locale ? preview.ui_locale : "…" })}
                      </option>
                      {(preview?.options?.ui_locales ?? []).map((l) => (
                        <option key={l} value={l}>{languageName(l, lang)}</option>
                      ))}
                    </Select>
                    <p className="hint">{t("pd.uiLocaleHint")}</p>
                  </div>
                </div>
                <div className="field">
                  <label htmlFor="p-tz">{t("pd.timezone")}</label>
                  <div>
                    <SuggestInput
                      id="p-tz"
                      value={timezone}
                      placeholder={t("pd.followExit")}
                      onChange={setTimezone}
                      suggestions={TIME_ZONES.map((z) => ({ value: z }))}
                    />
                    <p className="hint">{t("pd.timezoneHint")}</p>
                    {zoneChoice}
                  </div>
                </div>
                <div className="field">
                  <label htmlFor="p-geo">{t("pd.geo")}</label>
                  <div>
                    <input
                      id="p-geo"
                      value={geoText}
                      placeholder={t("pd.followExit")}
                      aria-invalid={geoBad}
                      onChange={(e) => setGeoText(e.target.value)}
                    />
                    <p className={geoBad ? "hint error" : "hint"}>{geoBad ? t("pd.geoBad") : t("pd.geoHint")}</p>
                  </div>
                </div>
                <div className="field">
                  <label htmlFor="p-screen">{t("pd.screen")}</label>
                  <div>
                    <div className="row">
                      <Select
                        id="p-screen"
                        value={overrides.screen ? `${overrides.screen.width}x${overrides.screen.height}` : ""}
                        onChange={(e) => {
                          if (!e.target.value) return setOv({ screen: undefined });
                          const [w, h] = e.target.value.split("x").map(Number);
                          setOv({
                            screen: {
                              width: w,
                              height: h,
                              device_pixel_ratio:
                                overrides.screen?.device_pixel_ratio ?? preview?.base?.device_pixel_ratio ?? 1,
                            },
                          });
                        }}
                      >
                        <option value="">{t("pd.asMonitor")}</option>
                        {(preview?.options?.screens ?? []).map(([w, h]) => (
                          <option key={`${w}x${h}`} value={`${w}x${h}`}>{w}×{h}</option>
                        ))}
                      </Select>
                      {overrides.screen && <Select
                        aria-label={t("pd.dpr")}
                        title={t("pd.dpr")}
                        value={overrides.screen?.device_pixel_ratio ?? preview?.base?.device_pixel_ratio ?? 1}
                        onChange={(e) => {
                          const dpr = Number(e.target.value);
                          const [w, h] = overrides.screen
                            ? [overrides.screen.width, overrides.screen.height]
                            : preview?.base?.screen ?? [0, 0];
                          setOv({ screen: { width: w, height: h, device_pixel_ratio: dpr } });
                        }}
                      >
                        {(preview?.options?.device_pixel_ratios ?? [1]).map((d) => (
                          <option key={d} value={d}>{Math.round(d * 100)}%</option>
                        ))}
                      </Select>}
                    </div>
                    <p className="hint">{t("pd.screenHint")}</p>
                  </div>
                </div>
                <div className="field">
                  <label htmlFor="p-cores">{t("pd.cores")}</label>
                  <div>
                    <Select
                      id="p-cores"
                      value={overrides.cores ?? ""}
                      onChange={(e) => setOv({ cores: e.target.value ? Number(e.target.value) : undefined })}
                    >
                      <option value="">{t("pd.asMachine", { v: preview?.base?.cores ?? "…" })}</option>
                      {(preview?.options?.cores ?? []).map((c) => <option key={c} value={c}>{c}</option>)}
                    </Select>
                  </div>
                </div>
                <div className="field">
                  <label htmlFor="p-mem">{t("pd.memory")}</label>
                  <div>
                    <Select
                      id="p-mem"
                      value={overrides.memory_gb ?? ""}
                      onChange={(e) => setOv({ memory_gb: e.target.value ? Number(e.target.value) : undefined })}
                    >
                      <option value="">{t("pd.asMachine", { v: preview?.base?.memory_gb ?? "…" })}</option>
                      {(preview?.options?.memory_gb ?? []).map((m) => <option key={m} value={m}>{m}</option>)}
                    </Select>
                    <p className="hint">{t("pd.memoryHint")}</p>
                  </div>
                </div>
                <div className="field">
                  <label htmlFor="p-gpu">{t("pd.gpu")}</label>
                  <div>
                    {preview?.host_chip && !overrides.gpu ? (
                      <>
                        <Select id="p-gpu" value="" disabled onChange={() => {}}>
                          <option value="">{preview.host_chip}</option>
                        </Select>
                        <p className="hint">{t("pd.gpuHostChip", { chip: preview.host_chip })}</p>
                      </>
                    ) : (
                      <>
                        <Select
                          id="p-gpu"
                          value={overrides.gpu ?? ""}
                          onChange={(e) => setOv({ gpu: e.target.value || undefined })}
                        >
                          <option value="">{t("pd.asMachine", { v: preview?.base ? gpuName(preview.base.gpu) : "…" })}</option>
                          {(preview?.options?.gpus ?? []).map((g) => (
                            <option key={g.id} value={g.id}>{gpuName(g.renderer)}</option>
                          ))}
                        </Select>
                        <p className="hint">{t("pd.gpuHint")}</p>
                      </>
                    )}
                  </div>
                </div>
                {Object.keys(overrides).length > 0 && (
                  <div className="field">
                    <label />
                    <div>
                      <button className="ghost" onClick={() => { setOverrides({}); setGeoText(""); }}>
                        {t("pd.resetOverrides")}
                      </button>
                    </div>
                  </div>
                )}
              </>
            )}

            {tab === "Advanced" && (
              <>
                <div className="field">
                  <label htmlFor="pd-net-type">{t("pd.netType")}</label>
                  <div>
                    <select id="pd-net-type" disabled={machineLocked}
                      value={overrides.netinfo?.effectiveType ?? ""}
                      onChange={(e) => setOv({ netinfo: { ...overrides.netinfo,
                        effectiveType: (e.target.value || undefined) as NonNullable<MachineOverrides["netinfo"]>["effectiveType"] } })}>
                      <option value="">{t("pd.netReal")}</option>
                      {["slow-2g", "2g", "3g", "4g"].map((v) => <option key={v} value={v}>{v}</option>)}
                    </select>
                    <p className="hint">{t("pd.netHint")}</p>
                  </div>
                </div>
                {(["downlink", "rtt"] as const).map((key) => (
                  <div className="field" key={key}>
                    <label htmlFor={`pd-net-${key}`}>{t(key === "rtt" ? "pd.netRtt" : "pd.netDownlink")}</label>
                    <input id={`pd-net-${key}`} type="number" min="0"
                      max={key === "rtt" ? 3000 : 10} step={key === "rtt" ? 50 : 0.05}
                      disabled={machineLocked} placeholder={String(key === "rtt" ? 150 : 5.5)}
                      value={overrides.netinfo?.[key] ?? ""}
                      onChange={(e) => setOv({ netinfo: { ...overrides.netinfo,
                        [key]: e.target.value === "" ? undefined : Number(e.target.value) } })} />
                  </div>
                ))}
                <div className="field">
                  <label htmlFor="pd-net-save">{t("pd.netSave")}</label>
                  <select id="pd-net-save" disabled={machineLocked}
                    value={overrides.netinfo?.saveData === undefined ? "" : String(overrides.netinfo.saveData)}
                    onChange={(e) => setOv({ netinfo: { ...overrides.netinfo,
                      saveData: e.target.value === "" ? undefined : e.target.value === "true" } })}>
                    <option value="">{t("pd.netReal")}</option>
                    <option value="false">false</option>
                    <option value="true">true</option>
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="pd-fonts-hidden">{t("pd.fontsHidden")}</label>
                  <div>
                    <textarea id="pd-fonts-hidden" disabled={machineLocked}
                      value={(overrides.fonts_hidden ?? []).join("\n")}
                      onChange={(e) => setOv({ fonts_hidden: e.target.value ? e.target.value.split("\n") : undefined })}
                      onBlur={() => setOv({ fonts_hidden: overrides.fonts_hidden?.map((s) => s.trim()).filter(Boolean) })} />
                    <p className="hint">{t("pd.fontsHiddenHint")}</p>
                  </div>
                </div>
                <div className="field">
                  <label>{t("pd.noise")}</label>
                  <div>
                    <div className="muted small">
                      {t("pd.noiseHint")}
                    </div>
                  </div>
                </div>
                <div className="field">
                  <label htmlFor="pd-canvas">{t("pd.canvasMode")}</label>
                  <div>
                    <Select
                      id="pd-canvas"
                      value={overrides.canvas ?? "noise"}
                      disabled={machineLocked}
                      onChange={(e) =>
                        setOv({ canvas: e.target.value === "real" ? "real" : undefined })
                      }
                    >
                      <option value="noise">{t("pd.canvasNoise")}</option>
                      <option value="real">{t("pd.canvasReal")}</option>
                    </Select>
                    <div className="muted small">
                      {machineLocked ? t("pd.machineLockedTeam") : t("pd.canvasHint")}
                    </div>
                  </div>
                </div>
              </>
            )}
          </div>

          <aside className="overview">
            <h3>{t("pd.overview")}</h3>
            {/* Here rather than under the machine list: the list scrolls and this
                column is beside every tab, so the warning cannot scroll away. */}
            {chosenPersona && foreign(chosenPersona) && (
              <div className="verdict bad" style={{ marginBottom: "var(--s-3)" }}>
                {t("pd.osMismatch", { host: HOST_OS ?? "", os: osOf(chosenPersona) })}
              </div>
            )}
            {/* A fact, not a warning: a catalogue machine is a model many real
                computers share, and the profiles that use it still differ in
                canvas and audio seed and proxy. What links accounts is a shared
                exit, cookies or an ad account. The amber box read as a defect
                to a tester with five profiles on one MacBook model (22.11.2026). */}
            {chosenPersona && sharedWith.length > 0 && (
              <div className="muted small" style={{ marginBottom: "var(--s-3)" }}>
                {t("pd.machineShared", { names: sharedWith.join(", ") })}
                {!machineLocked && unused.length > 0 && (
                  <div style={{ marginTop: "var(--s-2)" }}>
                    <button
                      className="ghost"
                      onClick={() => {
                        const id = pickWeighted(unused);
                        if (!id) return;
                        const was = chosenPersona ? osOf(chosenPersona) : undefined;
                        const next = personas.find((x) => x.id === id);
                        if (was && next && was !== osOf(next)) setOv({ gpu: undefined, screen: undefined });
                        setPersonaId(id);
                      }}
                    >
                      {t("pd.pickUnused")}
                    </button>
                  </div>
                )}
              </div>
            )}
            {chosenPersona && (
              <dl className="kv" style={{ marginBottom: "var(--s-2)" }}>
                <dt>{t("pd.ovMachine")}</dt>
                <dd className="small">
                  {/* The card a site sees: a GPU picked in machine settings
                      replaces the persona's, and naming the persona's here
                      read as the choice not taking (tester, 05.12.2026). */}
                  {chosenPersona.os} · {chosenPersona.screen} ·{" "}
                  {overrides.gpu && preview ? preview.gpu_renderer : chosenPersona.gpu}
                  <div className="muted mono small">{chosenPersona.id}</div>
                </dd>
              </dl>
            )}
            {preview ? (
              <>
                <dl className="kv">
                  <dt>{t("pd.ovPlatform")}</dt>
                  <dd>{preview.platform}</dd>
                  <dt>{t("pd.ovUserAgent")}</dt>
                  <dd className="mono small">{preview.user_agent}</dd>
                  <dt>{t("pd.ovChrome")}</dt>
                  <dd>{preview.chrome_version}</dd>
                  <dt>{t("pd.ovClientHints")}</dt>
                  <dd className="small">{preview.client_hints}</dd>
                  <dt>{t("pd.ovScreen")}</dt>
                  <dd>
                    {preview.screen ?? t("pd.ovScreenMonitor")}
                    <span className="muted small">
                      {" "}{preview.screen
                        ? t("pd.ovScreenDetail", { avail: preview.avail ?? "", dpr: preview.device_pixel_ratio ?? "", depth: preview.color_depth })
                        : t("pd.ovScreenDepth", { depth: preview.color_depth })}
                    </span>
                    {/* The machine above is named with a screen of its own, and
                        nothing said that sites do not see it (issues #45, #47). */}
                    {!preview.screen && preview.base && (
                      <div className="muted small">
                        {t("pd.ovScreenBase", { size: `${preview.base.screen[0]}×${preview.base.screen[1]}` })}
                      </div>
                    )}
                  </dd>
                  <dt>{t("pd.ovGpu")}</dt>
                  <dd className="small">
                    {preview.gpu_renderer}
                    <div className="muted">{preview.gpu_vendor} · {t("pd.ovWebglExt", { n: preview.webgl_extensions })}</div>
                  </dd>
                  <dt>{t("pd.ovWebgpu")}</dt>
                  <dd>{preview.webgpu ?? t("pd.ovFollowsHost")}</dd>
                  <dt>{t("pd.ovCpuRam")}</dt>
                  <dd>
                    {t("pd.ovCores", { n: preview.hardware_concurrency, gb: preview.device_memory })}
                    {preview.js_heap_gb !== null && (
                      <span className="muted small"> · {t("pd.ovHeap", { gb: preview.js_heap_gb })}</span>
                    )}
                  </dd>
                  <dt>{t("pd.ovTouch")}</dt>
                  <dd>{preview.max_touch_points}</dd>
                  <dt>{t("pd.ovTimezone")}</dt>
                  <dd>
                    {timezone.trim()
                      ? preview.timezone
                      : t("pd.ovFollowsExit", {
                          tz: pxCheck?.timezone
                            ?? proxies.find((x) => x.id === proxyId)?.last_timezone
                            ?? editing?.proxy?.last_timezone
                            ?? "?",
                        })}
                  </dd>
                  <dt>{t("pd.ovLanguages")}</dt>
                  <dd>
                    {preview.languages.join(", ")}
                    <span className="muted small"> · {t("pd.ovUiLocale", { l: preview.ui_locale })}</span>
                  </dd>
                  <dt>{t("pd.ovFonts")}</dt>
                  <dd>{preview.fonts}</dd>
                  <dt>{t("pd.ovAudio")}</dt>
                  <dd>{t("pd.ovAudioRate", { hz: preview.audio_sample_rate })}</dd>
                  <dt>{t("pd.ovVoices")}</dt>
                  <dd>{preview.voices ?? t("pd.ovFollowsHost")}</dd>
                  <dt>{t("pd.ovMedia")}</dt>
                  <dd>{preview.media_devices ?? t("pd.ovFollowsHost")}</dd>
                  <dt>{t("pd.ovWebrtc")}</dt>
                  <dd className="small">{preview.webrtc}</dd>
                  <dt>{t("pd.ovGeo")}</dt>
                  <dd className="small">
                    {preview.geolocation
                      ? t("pd.ovGeoPinned", { lat: preview.geolocation.latitude, lng: preview.geolocation.longitude })
                      : t("pd.ovGeoFollows")}
                  </dd>
                  <dt>{t("pd.ovSource")}</dt>
                  <dd className="small">
                    {preview.persona_source === "measured" ? t("pd.measured") : t("pd.derived")}
                    {" · "}{t("pd.ovWeight", { pct: (preview.persona_weight * 100).toFixed(1) })}
                  </dd>
                  <dt>{t("pd.ovNoise")}</dt>
                  <dd>
                    {[
                      preview.noise.canvas && t("pd.noiseCanvas"),
                      preview.noise.audio && t("pd.noiseAudio"),
                      preview.noise.client_rects && t("pd.noiseGeometry"),
                    ]
                      .filter(Boolean)
                      .join(", ") || t("pd.noiseNone")}
                  </dd>
                </dl>

                <div style={{ marginTop: "var(--s-4)" }}>
                  {problems.length === 0 ? (
                    <div className="verdict good">
                      {t("pd.consistent")}
                    </div>
                  ) : (
                    <div className="verdict bad">
                      {problems.map((p) => (
                        <div key={p}>{p}</div>
                      ))}
                    </div>
                  )}
                </div>
              </>
            ) : (
              <p className="muted small">{t("pd.pickMachine")}</p>
            )}
          </aside>
        </div>

        <div className="modalFoot">
          {error && <span className="error">{error}</span>}
          {!error && needsProject && !pickedProject && <span className="hint">{t("pd.needProject")}</span>}
          <div className="spacer" />
          <button className="ghost" onClick={onClose}>
            {t("ui.cancel")}
          </button>
          <button
            className="primary"
            disabled={busy || !personaId || problems.length > 0 || geoBad || (needsProxy && !hasProxy) || (needsProject && !pickedProject)}
            onClick={save}
          >
            {busy ? t("ui.saving") : editing ? t("ui.save") : t("ui.create")}
          </button>
        </div>
      </div>
    </div>
  );
}

function splitList(raw: string, sep = ","): string[] {
  return raw
    .split(sep)
    .map((s) => s.trim())
    .filter(Boolean);
}
