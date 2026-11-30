import React, { useState } from "react";
import { S } from "../settings/shared/AwsConnectWizard";

// First and last name are required for every person (Stefan, 25 Nov 2026), so people can be listed by name.
// New accounts and accounts from before this rule are asked once, right after sign-in, before anything else.
// The API (profile-handler) refuses a profile without both names, so this screen cannot be skipped by saving elsewhere.

function getApiBase(): string {
  return (window as any).__NIAGAROS_CONFIG__?.REACT_APP_API_BASE_URL || "";
}

export interface ProfileName {
  required: boolean;
  firstName: string;
  lastName: string;
}

/** Whether this person still has to enter a first and last name. Any error counts as "not required", so a
 *  failing profile service never locks anyone out. */
export async function fetchNameStatus(token: string): Promise<ProfileName> {
  try {
    const resp = await fetch(`${getApiBase()}/profile`, {
      headers: { Authorization: `Bearer ${token}` },
      cache: "no-store",
    });
    if (!resp.ok) return { required: false, firstName: "", lastName: "" };
    const d = await resp.json();
    let first = d.first_name || "", last = d.last_name || "";
    if (!first && !last && d.full_name) {
      const parts = String(d.full_name).trim().split(/\s+/);
      first = parts[0] || "";
      last = parts.slice(1).join(" ");
    }
    return { required: d.name_required === true, firstName: first, lastName: last };
  } catch {
    return { required: false, firstName: "", lastName: "" };
  }
}

export default function NameStep({ email, initial, onDone, onSignOut }: {
  email: string; initial: ProfileName; onDone: () => void; onSignOut: () => void;
}) {
  const [first, setFirst] = useState(initial.firstName);
  const [last, setLast] = useState(initial.lastName);
  const [errors, setErrors] = useState<{ first?: string; last?: string; form?: string }>({});
  const [saving, setSaving] = useState(false);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    const errs: { first?: string; last?: string } = {};
    if (!first.trim()) errs.first = "First name is required";
    if (!last.trim()) errs.last = "Last name is required";
    setErrors(errs);
    if (errs.first || errs.last) return;
    setSaving(true);
    try {
      const token = localStorage.getItem("niagaros_token") || "";
      const resp = await fetch(`${getApiBase()}/profile`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
        body: JSON.stringify({ first_name: first.trim(), last_name: last.trim() }),
      });
      if (!resp.ok) {
        const d = await resp.json().catch(() => ({}));
        setErrors({ form: d.error || "Your name could not be saved. Please try again." });
        return;
      }
      onDone();
    } catch {
      setErrors({ form: "Your name could not be saved. Please check your connection and try again." });
    } finally {
      setSaving(false);
    }
  };

  const fieldError = (msg?: string) => msg ? <div style={{ color: "#fca5a5", fontSize: 12.5, marginTop: 6 }}>{msg}</div> : null;

  return (
    <div style={S.page}>
      <form style={S.card} onSubmit={save} noValidate aria-labelledby="name-step-title">
        <h1 id="name-step-title" style={S.title}>Add your name</h1>
        <p style={S.sub}>
          Your first and last name are shown to your team, for example on tasks, reviews and audit history.
          Both are required.
        </p>
        {errors.form && <div style={S.error} role="alert">{errors.form}</div>}
        <div style={{ marginBottom: 18 }}>
          <label htmlFor="ns-first" style={S.label}>First name *</label>
          <input id="ns-first" style={{ ...S.input, ...(errors.first ? { borderColor: "#ef4444" } : {}) }} value={first}
            onChange={e => { setFirst(e.target.value); setErrors(x => ({ ...x, first: undefined })); }}
            autoComplete="given-name" maxLength={100} required aria-required="true" aria-invalid={!!errors.first} autoFocus />
          {fieldError(errors.first)}
        </div>
        <div style={{ marginBottom: 24 }}>
          <label htmlFor="ns-last" style={S.label}>Last name *</label>
          <input id="ns-last" style={{ ...S.input, ...(errors.last ? { borderColor: "#ef4444" } : {}) }} value={last}
            onChange={e => { setLast(e.target.value); setErrors(x => ({ ...x, last: undefined })); }}
            autoComplete="family-name" maxLength={100} required aria-required="true" aria-invalid={!!errors.last} />
          {fieldError(errors.last)}
        </div>
        <button type="submit" style={{ ...S.btn, opacity: saving ? 0.7 : 1 }} disabled={saving}>
          {saving ? "Saving…" : "Continue"}
        </button>
        <p style={{ color: "#4e627a", fontSize: 12, margin: "20px 0 0", textAlign: "center" }}>
          Signed in as {email} ·{" "}
          <button type="button" onClick={onSignOut}
            style={{ background: "none", border: "none", padding: 0, color: "#94a3b8", fontSize: 12, cursor: "pointer", textDecoration: "underline" }}>
            Sign out
          </button>
        </p>
      </form>
    </div>
  );
}
