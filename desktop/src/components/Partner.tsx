// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

import { Fragment, useState } from "react";
import { api } from "../api";
import { useI18n } from "../i18n";
import { Icon, IconButton } from "./Icon";

/** The proxy shops Fury is partnered with: proxys.io agreed 03.11.2026,
 *  Proxyline added 21.12.2026.
 *
 *  Said to be partners on the card itself: Fury is open source and handed to
 *  careful people, and an advert dressed as advice would cost more trust than
 *  it earns. A shop's codes are tied to the referral account, so a purchase
 *  with a code counts even when the person never followed the link; a shop
 *  without codes counts by the link alone, and its text promises no discount.
 *  Nothing is fetched or reported: the link opens in the system browser and
 *  the codes are plain text. */
const SHOPS: {
  name: string;
  url: string;
  detail: "partner.proxysDetail" | "partner.proxylineDetail";
  codes: { code: string; detail: "partner.fury10" | "partner.fury35" }[];
}[] = [
  {
    name: "proxys.io",
    url: "https://proxys.io/?refid=278406",
    detail: "partner.proxysDetail",
    codes: [
      { code: "FURY10", detail: "partner.fury10" },
      { code: "FURY35", detail: "partner.fury35" },
    ],
  },
  {
    name: "proxyline.net",
    url: "https://proxyline.net/?ref=489541",
    detail: "partner.proxylineDetail",
    codes: [],
  },
];

/** The card: every shop with its own link, and a copy button for each code.
 *  `onHide` adds a heading with a close button, for the copy the proxies
 *  toolbar opens. */
export function PartnerCard({ onHide }: { onHide?: () => void }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState<string | null>(null);
  const [copyFailed, setCopyFailed] = useState(false);

  const copy = async (code: string) => {
    setCopyFailed(false);
    try {
      await navigator.clipboard.writeText(code);
      setCopied(code);
      window.setTimeout(() => setCopied((c) => (c === code ? null : c)), 2000);
    } catch {
      // The code is on screen and selectable, so a refusing webview leaves
      // something to copy by hand; said rather than swallowed.
      setCopyFailed(true);
    }
  };

  return (
    <div className="partnerCard">
      {onHide && (
        <div className="productRow">
          <div className="productText productName">{t("partner.buy")}</div>
          <IconButton icon="close" label={t("partner.hide")} onClick={onHide} />
        </div>
      )}
      {SHOPS.map((shop) => (
        <Fragment key={shop.name}>
          <div className="productRow">
            <span className="productIcon">
              <Icon name="globe" size={18} />
            </span>
            <div className="productText">
              <div className="productName">
                {shop.name} <span className="badge">{t("partner.badge")}</span>
              </div>
              <div className="muted small">{t(shop.detail)}</div>
            </div>
            <button className="primary" onClick={() => void api.openUrl(shop.url)}>
              {t("partner.open")} <Icon name="external" size={13} />
            </button>
          </div>
          {shop.codes.map((c) => (
            <div key={c.code} className="productRow partnerCode">
              <code className="mono">{c.code}</code>
              <span className="productText small">{t(c.detail)}</span>
              <button className="ghost" onClick={() => void copy(c.code)}>
                <Icon name="copy" size={13} /> {copied === c.code ? t("partner.copied") : t("partner.copy")}
              </button>
            </div>
          ))}
        </Fragment>
      ))}
      <p className="muted small partnerNote">{copyFailed ? t("partner.copyFailed") : t("partner.note")}</p>
    </div>
  );
}
