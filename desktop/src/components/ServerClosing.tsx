// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

import { useState } from "react";
import { api, type Me } from "../api";
import { OUR_SERVERS } from "../defaults";
import { languageNames, useI18n } from "../i18n";
import { Icon } from "./Icon";

/** Our team server closes to teams that are not ours on 15 January 2027, and
 *  what they keep there is deleted.
 *
 *  Said in the application because the server has no way to send mail, and
 *  shown only to people signed in to that server (the owner, 27.12.2026).
 *  "Later" hides it until the next start and no longer: a notice about data
 *  being deleted must not be one careless press from never being seen again.
 *
 *  Remove this file, its line in App.tsx and the `app.closing*` strings in the
 *  first release after the date. */
const CLOSES = new Date(2027, 0, 15);

/** The one organisation that stays: the server's own. */
const STAYS = "01a01099-97e3-7d83-b5a5-2bc3c42adc9a";

export function serverClosingFor(
  me: Pick<Me, "org_id"> | null,
  serverUrl: string | null | undefined,
  now = new Date(),
): boolean {
  if (!me || !serverUrl || me.org_id === STAYS) return false;
  // Through the day itself, by this computer's clock.
  if (now >= new Date(2027, 0, 16)) return false;
  try {
    return OUR_SERVERS.includes(new URL(serverUrl).hostname);
  } catch {
    return false;
  }
}

export function ServerClosing({ me, serverUrl }: { me: Me | null; serverUrl: string | null | undefined }) {
  const { t, resolved } = useI18n();
  const [hidden, setHidden] = useState(false);
  if (hidden || !me || !serverClosingFor(me, serverUrl)) return null;
  const date = new Intl.DateTimeFormat(languageNames[resolved].tag, {
    day: "numeric",
    month: "long",
    year: "numeric",
  }).format(CLOSES);
  // Moving a profile out needs rights an owner and an admin have; anyone else
  // would follow the steps into a refusal.
  const canMove = me.role === "owner" || me.role === "admin";
  return (
    <div className="notice" role="alert">
      <Icon name="alert" size={15} />
      <div style={{ flex: 1 }}>
        <strong>{t("app.closingTitle", { date })}</strong>
        <div style={{ marginTop: "var(--s-1)" }}>
          {canMove
            ? t("app.closingHow", { move: t("bar.moveTo"), here: t("bar.moveHereNone") })
            : t("app.closingMember")}
        </div>
      </div>
      {canMove && (
        <button
          className="ghost"
          onClick={() =>
            void api.openUrl("https://github.com/furyteamtop/fury-antidetect-browser/blob/main/docs/13-self-hosting.md")
          }
        >
          {t("app.closingOwn")}
        </button>
      )}
      <button className="ghost" onClick={() => setHidden(true)}>
        {t("app.updateLater")}
      </button>
    </div>
  );
}
