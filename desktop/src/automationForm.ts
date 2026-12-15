// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

import type { AutomationInputDef } from "./api";

/** What the run dialog remembers between openings, per automation. Bulk
 *  proxies and password fields are left out on purpose: they carry
 *  credentials, and localStorage is plain text on disk. */
export interface RememberedForm {
  customUrls?: string;
  runCount?: number | "";
  concurrency?: number | "";
  minDwell?: number | "";
  maxDwell?: number | "";
  background?: boolean;
  proxyMode?: "profile" | "direct";
  customValues?: Record<string, unknown>;
}

const key = (automationId: string) => `fury.automation.form.${automationId}`;

export function loadForm(automationId: string): RememberedForm {
  try {
    const raw = localStorage.getItem(key(automationId));
    const parsed = raw ? JSON.parse(raw) : null;
    return parsed && typeof parsed === "object" ? (parsed as RememberedForm) : {};
  } catch {
    return {};
  }
}

export function saveForm(automationId: string, form: RememberedForm): void {
  try {
    localStorage.setItem(key(automationId), JSON.stringify(form));
  } catch {
    // Storage full or unavailable: the dialog still works, it just forgets.
  }
}

/** Field types by key, sections flattened. */
export function fieldTypes(fields?: AutomationInputDef[]): Map<string, string> {
  const out = new Map<string, string>();
  const walk = (list?: AutomationInputDef[]) => {
    for (const f of list ?? []) {
      if (f.type === "section") walk(f.fields);
      else if (f.key) out.set(f.key, f.type);
    }
  };
  walk(fields);
  return out;
}

/** The values worth keeping: only keys the manifest still declares, never
 *  passwords or anything named like proxies. */
export function keepableValues(
  values: Record<string, unknown>,
  types: Map<string, string>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(values)) {
    const type = types.get(k);
    if (type === undefined || type === "password" || /prox/i.test(k)) continue;
    out[k] = v;
  }
  return out;
}
