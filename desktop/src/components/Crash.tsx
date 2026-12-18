// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

import { Component, type ErrorInfo, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { isDesktop } from "../api";
import { useI18n } from "../i18n";

/** Writes a failure in the window to agent.log, the file a bug report already
 *  carries. Without this a window that broke left nothing behind: React
 *  unmounts the whole tree on an error thrown while rendering, the window
 *  shows its dark background and nothing else, and the only cure was to quit
 *  the application (tester on an M1, 18.12.2026: "the window turns completely
 *  black when a profile starts"). Best effort: logging must never throw. */
export function reportUiError(what: string): void {
  if (!isDesktop) return;
  // A loop that throws on every poll would otherwise fill the log.
  if (sent >= MAX_REPORTS) return;
  sent += 1;
  void invoke("ui_error", { message: what.slice(0, 8000) }).catch(() => {});
}
let sent = 0;
const MAX_REPORTS = 20;

/** Errors outside rendering (event handlers, promises nobody awaited) do not
 *  unmount anything, but they are written down too, since they are how a
 *  state the renderer later trips over usually begins. */
export function watchUiErrors(): void {
  window.addEventListener("error", (e) => {
    reportUiError(`error: ${e.message} at ${e.filename}:${e.lineno}:${e.colno}\n${e.error?.stack ?? ""}`);
  });
  window.addEventListener("unhandledrejection", (e) => {
    const r = e.reason;
    reportUiError(`unhandled rejection: ${r?.stack ?? r?.message ?? String(r)}`);
  });
}

/** Catches an error thrown while rendering and shows it, with a way back,
 *  instead of a black window. */
export class CrashGuard extends Component<{ children: ReactNode }, { error: Error | null; stack: string }> {
  state = { error: null as Error | null, stack: "" };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    const stack = info.componentStack ?? "";
    this.setState({ stack });
    reportUiError(`render: ${error?.stack ?? String(error)}\ncomponents:${stack}`);
  }

  render() {
    if (this.state.error) return <CrashScreen error={this.state.error} stack={this.state.stack} />;
    return this.props.children;
  }
}

function CrashScreen({ error, stack }: { error: Error; stack: string }) {
  const { t } = useI18n();
  const text = `${error?.stack ?? String(error)}\n${stack}`.trim();
  return (
    <div className="crash">
      <h1>{t("crash.title")}</h1>
      <p>{t("crash.body")}</p>
      <pre className="mono">{text}</pre>
      <button className="primary" onClick={() => window.location.reload()}>
        {t("crash.reload")}
      </button>
    </div>
  );
}
