// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

import { useEffect, useRef, useState } from "react";
import { api, type MihomoNode } from "../api";
import { useI18n } from "../i18n";

/** A Mihomo node (VLESS, Trojan, Shadowsocks, VMess, Hysteria2, TUIC), pasted
 *  as a share link or as its settings. The same in the proxy dialog and in the
 *  profile editor's inline form.
 *
 *  The agent reads what is pasted (agent/src/mihomo_nodes.rs), so there is one
 *  reader of links, and the node it found is shown back by type, server and
 *  name, so the paste visibly took. Several nodes at once belong in the
 *  subscription import, and the hint says so. */
export function MihomoNodeField({
  id,
  initial,
  onNode,
  readOnly = false,
}: {
  id?: string;
  /** The stored settings (JSON) when editing a local node. */
  initial: string;
  onNode: (node: MihomoNode | null) => void;
  readOnly?: boolean;
}) {
  const { t, say } = useI18n();
  const [text, setText] = useState(initial);
  const [found, setFound] = useState<MihomoNode | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const seq = useRef(0);

  useEffect(() => {
    const value = text.trim();
    const mine = ++seq.current;
    if (!value) {
      setFound(null);
      setProblem(null);
      onNode(null);
      return;
    }
    const timer = setTimeout(async () => {
      try {
        const r = await api.mihomoRead({ text: value });
        if (mine !== seq.current) return;
        if (r.nodes.length === 1) {
          setFound(r.nodes[0]);
          setProblem(null);
          onNode(r.nodes[0]);
        } else {
          setFound(null);
          onNode(null);
          setProblem(r.nodes.length > 1 ? t("mh.several", { n: r.nodes.length }) : (r.skipped[0] ?? t("mh.notANode")));
        }
      } catch (e) {
        if (mine !== seq.current) return;
        setFound(null);
        onNode(null);
        setProblem(say(e));
      }
    }, 350);
    return () => clearTimeout(timer);
    // onNode is a setter from the parent; reading again on its identity would loop.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [text]);

  return (
    <>
      <textarea
        id={id}
        value={text}
        readOnly={readOnly}
        autoFocus={!readOnly}
        spellCheck={false}
        autoComplete="off"
        rows={4}
        style={{ fontFamily: "var(--mono)", fontSize: 12 }}
        placeholder={"vless://…@server:443?security=reality&…#Name\ntrojan://… · ss://… · vmess://… · hysteria2://… · tuic://…"}
        onChange={(e) => setText(e.target.value)}
      />
      <p className="hint">
        {found
          ? t("mh.found", { kind: found.kind, server: `${found.server}:${found.port}`, name: found.name })
          : problem ?? t("mh.hint")}
      </p>
    </>
  );
}
