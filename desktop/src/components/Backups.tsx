// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

import { useEffect, useState } from "react";
import { api, type BackupStatus } from "../api";
import { useI18n } from "../i18n";
import { ago } from "../when";
import { PasswordPair } from "./PasswordPair";

type T = ReturnType<typeof useI18n>["t"];

/** What stopped the backups, in words. */
export function backupProblem(s: BackupStatus, t: T): string {
  return s.problem?.kind === "folder"
    ? t("bk.problemFolder", { dir: s.dir, detail: s.problem.detail })
    : t("bk.problemPhrase");
}

/** Automatic backups of this machine's profiles (agent/src/backup.rs).
 *
 *  The passphrase is asked for twice and can be generated, and the sentence
 *  under it says to keep it elsewhere: the machine these copies exist for is
 *  the one whose own memory of it was lost. */
export function Backups({ onRestore }: { onRestore: (dir: string) => void }) {
  const { t, say, resolved } = useI18n();
  const [st, setSt] = useState<BackupStatus | null>(null);
  const [form, setForm] = useState({ enabled: false, hours: "24", keep: "5", dir: "" });
  const [phrase, setPhrase] = useState("");
  const [again, setAgain] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const fill = (s: BackupStatus) => {
    setSt(s);
    setForm({ enabled: s.enabled, hours: String(s.hours), keep: String(s.keep), dir: s.dir });
  };
  useEffect(() => {
    api.backupStatus().then(fill, (e) => setError(say(e)));
    // Only the state line follows; what is being typed is left alone.
    const timer = setInterval(() => api.backupStatus().then(setSt, () => {}), 2000);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const run = async (work: () => Promise<BackupStatus>) => {
    setBusy(true);
    setError(null);
    try {
      fill(await work());
      setPhrase("");
      setAgain("");
    } catch (e) {
      setError(say(e));
    } finally {
      setBusy(false);
    }
  };

  if (!st) {
    return (
      <div className="settingsGroup">
        <h2>{t("bk.title")}</h2>
        {error && <p className="error">{error}</p>}
      </div>
    );
  }

  const hours = Number(form.hours);
  const keep = Number(form.keep);
  const needPhrase = form.enabled && (!st.has_passphrase || st.problem?.kind === "passphrase");
  const changed =
    form.enabled !== st.enabled || hours !== st.hours || keep !== st.keep || form.dir !== st.dir || phrase !== "";
  const wrong =
    phrase !== again ? t("bk.mismatch") : phrase !== "" && [...phrase].length < 8 ? t("bk.short") : null;
  const back = hours * keep;
  const digits = (v: string) => v.replace(/\D/g, "").slice(0, 3);

  return (
    <div className="settingsGroup">
      <h2>{t("bk.title")}</h2>
      <p>{t("bk.hint")}</p>
      {st.enabled && st.problem && <p className="error">{backupProblem(st, t)}</p>}
      <label style={{ display: "flex", gap: 8, alignItems: "center" }}>
        <input
          type="checkbox"
          style={{ width: "auto" }}
          checked={form.enabled}
          disabled={busy}
          onChange={(e) => {
            // Off is one click; on needs the rest of the form, then Save.
            if (!e.target.checked && st.enabled) {
              void run(() =>
                api.backupSet({ enabled: false, hours: st.hours, keep: st.keep, dir: st.dir, passphrase: null }));
            } else setForm({ ...form, enabled: e.target.checked });
          }}
        />
        {t("bk.on")}
      </label>

      {form.enabled && (
        <div style={{ display: "grid", gap: "var(--s-2)", maxWidth: 460, marginTop: "var(--s-3)" }}>
          <label className="row" style={{ alignItems: "center" }}>
            <span style={{ flex: 1 }}>{t("bk.every")}</span>
            <input style={{ width: 80 }} inputMode="numeric" value={form.hours} disabled={busy}
              onChange={(e) => setForm({ ...form, hours: digits(e.target.value) })} />
          </label>
          <label className="row" style={{ alignItems: "center" }}>
            <span style={{ flex: 1 }}>{t("bk.keep")}</span>
            <input style={{ width: 80 }} inputMode="numeric" value={form.keep} disabled={busy}
              onChange={(e) => setForm({ ...form, keep: digits(e.target.value).slice(0, 2) })} />
          </label>
          {back > 0 && (
            <p className="hint" style={{ margin: 0 }}>
              {back < 72 ? t("bk.reachHours", { n: back }) : t("bk.reachDays", { n: Math.floor(back / 24) })}
            </p>
          )}
          <label>
            {t("bk.folder")}
            <input value={form.dir} disabled={busy} spellCheck={false} autoCapitalize="off" autoCorrect="off"
              onChange={(e) => setForm({ ...form, dir: e.target.value })} />
          </label>
          <PasswordPair password={phrase} again={again} onPassword={setPhrase} onAgain={setAgain}
            labels={[t("ex.passphrase"), t("bk.phraseAgain")]} />
          {st.has_passphrase && !needPhrase && <p className="hint" style={{ margin: 0 }}>{t("bk.phraseSaved")}</p>}
          <p className="hint" style={{ margin: 0 }}>{t("bk.phraseHint")}</p>
          {wrong && (phrase !== "" || again !== "") && <p className="error" style={{ margin: 0 }}>{wrong}</p>}
        </div>
      )}

      <div className="row" style={{ marginTop: "var(--s-3)", flexWrap: "wrap" }}>
        {form.enabled && (
          <button
            className="primary"
            disabled={busy || !changed || !!wrong || !(hours > 0) || !(keep > 0) || !form.dir.trim() || (needPhrase && !phrase)}
            onClick={() => void run(() =>
              api.backupSet({ enabled: true, hours, keep, dir: form.dir, passphrase: phrase || null }))}
          >
            {t("bk.save")}
          </button>
        )}
        {st.enabled && (
          <button disabled={busy || st.running || changed || st.problem?.kind === "passphrase"}
            onClick={() => void run(api.backupRun)}>
            {t("bk.run")}
          </button>
        )}
        <button disabled={busy} onClick={() => onRestore(st.dir)}>{t("bk.restore")}</button>
      </div>

      {error && <p className="error">{error}</p>}
      {st.enabled && (
        <>
          <p className="hint">
            {t("bk.state", { n: st.copied, m: st.profiles, mb: Math.round(st.bytes / 1048576) })}
            {st.last && !st.running && ` ${t("bk.last", { when: ago(new Date(st.last * 1000).toISOString(), resolved) })}`}
            {st.running && ` ${t("bk.running")}`}
            {st.open > 0 && ` ${t("bk.open", { n: st.open })}`}
          </p>
          {st.failed.length > 0 && (
            <div className="error">
              {t("bk.failed", { n: st.failed.length })}
              <ul style={{ margin: 0, paddingInlineStart: "1.2em", maxHeight: 140, overflow: "auto" }}>
                {st.failed.map((f, i) => <li key={i}>{f.name}: {f.reason}</li>)}
              </ul>
            </div>
          )}
        </>
      )}
    </div>
  );
}
