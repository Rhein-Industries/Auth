"use strict";
// Shared by the portal and the sign-in page. Credentials stay in HttpOnly cookies: this
// file never reads cookies, stores tokens or builds absolute URLs.
(() => {
  const base = document.querySelector('meta[name="riauth-base"]').content;
  const busy = new WeakSet();
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  function failure(status, code, description) {
    const error = new Error(description || "Request failed");
    error.status = status; error.code = code; error.description = description; return error;
  }
  async function send(path, init) {
    const controller = new AbortController(), timeout = setTimeout(() => controller.abort(), 15000);
    try {
      let response;
      try {
        response = await fetch(`${base}${path}`, {
          ...init, credentials: "same-origin", mode: "same-origin", cache: "no-store",
          // Keep a verifiable Origin on same-origin POSTs in Firefox/WebKit even
          // though pages suppress referrers for external navigation.
          referrerPolicy: "same-origin", redirect: "error", signal: controller.signal
        });
      } catch { throw failure(0, "network_error", ""); }
      let data = null;
      try { data = await response.json(); } catch { /* Proxies and admission errors may not return JSON. */ }
      if (!response.ok) {
        throw failure(response.status, typeof data?.error === "string" ? data.error : "",
          typeof data?.error_description === "string" ? data.error_description : "");
      }
      return data;
    } finally { clearTimeout(timeout); }
  }
  // Only idempotent calls retry a busy server; a replayed credential POST would spend a code.
  async function retrying(request, retry) {
    for (const delay of retry ? [1000, 3000] : []) {
      try { return await request(); } catch (error) {
        if (error.status !== 503) throw error;
        await sleep(delay * (0.8 + Math.random() * 0.4));
      }
    }
    return request();
  }
  function get(path) {
    return retrying(() => send(path, { method: "GET", headers: { "Accept": "application/json" } }), true);
  }
  function post(path, body, options = {}) {
    return retrying(() => send(path, {
      method: "POST", body: JSON.stringify(body ?? {}),
      headers: { "X-Riauth-Portal": "1", "Content-Type": "application/json", "Accept": "application/json",
        ...(options.key ? { "Idempotency-Key": options.key } : {}) }
    }), options.retry === true);
  }
  // Buttons that act on a decision ignore activation for a moment after their screen
  // appears and after this window is shown or regains focus. A click aimed at a window that
  // just went away (double-click-jacking: frame-ancestors cannot help, the page is not
  // framed) cannot land on them. aria-disabled keeps keyboard focus where it is.
  const ARM_MS = 500, guarded = new Set();
  let armedUntil = 0, armTimer;
  function arm() {
    armedUntil = performance.now() + ARM_MS;
    for (const button of guarded) button.setAttribute("aria-disabled", "true");
    clearTimeout(armTimer);
    armTimer = setTimeout(() => { for (const button of guarded) button.removeAttribute("aria-disabled"); }, ARM_MS);
  }
  function guard(button, action) {
    guarded.add(button);
    if (performance.now() < armedUntil) button.setAttribute("aria-disabled", "true");
    button.addEventListener("click", (event) => {
      if (performance.now() < armedUntil) { event.preventDefault(); return; }
      action(event);
    });
  }
  window.addEventListener("focus", arm);
  window.addEventListener("pageshow", arm);
  document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") arm(); });
  arm();

  async function inFlight(button, fn) {
    if (busy.has(button)) return undefined;
    busy.add(button); button.disabled = true; button.setAttribute("aria-busy", "true");
    try { return await fn(); }
    finally { busy.delete(button); button.disabled = false; button.removeAttribute("aria-busy"); }
  }

  // Keep the same input for password managers and never copy its value to another element.
  for (const toggle of document.querySelectorAll(".password-entry .password-toggle[aria-controls]")) {
    const input = document.getElementById(toggle.getAttribute("aria-controls"));
    if (!input?.form || input.type !== "password") continue;
    function reveal(visible) {
      input.type = visible ? "text" : "password";
      toggle.setAttribute("aria-label", visible ? "Hide password" : "Show password");
    }
    function mask() { if (input.type !== "password") reveal(false); }
    toggle.hidden = false;
    toggle.addEventListener("mousedown", (event) => {
      if (document.activeElement === input) event.preventDefault();
    });
    toggle.addEventListener("click", (event) => {
      reveal(input.type === "password");
      if (event.detail) input.focus({ preventScroll: true });
    });
    input.parentElement.addEventListener("focusout", (event) => {
      if (!event.currentTarget.contains(event.relatedTarget)) mask();
    });
    input.form.addEventListener("submit", mask);
    input.form.addEventListener("reset", mask);
    document.addEventListener("visibilitychange", mask);
    window.addEventListener("blur", mask);
    window.addEventListener("pagehide", mask);
  }

  // One text input preserves leading zeroes, OTP autofill and whole-code paste.
  // Imported authenticators can use eight digits; new enrollments use six.
  const otpFields = new Map();
  function otp(id) { return otpFields.get(id); }
  for (const input of document.querySelectorAll("input[data-otp]")) {
    const label = input.labels[0], hint = document.getElementById(`${input.id}-hint`);
    const toggle = document.getElementById(`${input.id}-mode`);
    const defaults = { label: label.textContent, hint: hint?.textContent, recoveryAllowed: !!toggle };
    let settings = defaults, recovery = false;
    const pattern = input.dataset.otpDigits === "6" ? "[0-9]{6}" : "[0-9]{6}([0-9]{2})?";
    function render() {
      input.dataset.otpKind = recovery ? "recovery" : "authenticator";
      input.inputMode = recovery ? "text" : "numeric";
      input.autocomplete = recovery ? "off" : "one-time-code";
      input.maxLength = recovery ? 128 : input.dataset.otpDigits === "6" ? 6 : 8;
      input.placeholder = recovery ? "ri_recovery_…" : "000000";
      if (recovery) input.removeAttribute("pattern"); else input.pattern = pattern;
      label.textContent = recovery ? "Recovery code" : settings.label;
      if (hint) hint.textContent = recovery ? "Enter one of the recovery codes you saved." : settings.hint;
      if (toggle) {
        toggle.hidden = !settings.recoveryAllowed;
        toggle.textContent = recovery ? "Use an authenticator code" : "Use a recovery code";
      }
    }
    function clear() {
      input.value = "";
      input.dispatchEvent(new Event("input", { bubbles: true }));
    }
    const field = {
      value: () => input.value.trim() || null,
      valid: () => recovery || !input.value || new RegExp(`^${pattern}$`).test(input.value),
      configure(options) {
        settings = { ...defaults, ...options };
        if (!settings.recoveryAllowed && recovery) { recovery = false; clear(); }
        render();
      },
      reset() { recovery = false; clear(); render(); }
    };
    toggle?.addEventListener("click", () => {
      if (!settings.recoveryAllowed) return;
      recovery = !recovery; clear(); render(); input.focus();
    });
    input.addEventListener("paste", (event) => {
      if (recovery) return;
      const pasted = event.clipboardData?.getData("text/plain").replace(/\s+/g, "");
      if (!pasted || !new RegExp(`^${pattern}$`).test(pasted)) return;
      event.preventDefault(); input.value = pasted;
      input.dispatchEvent(new Event("input", { bubbles: true }));
    });
    input.form?.addEventListener("reset", () => field.reset());
    otpFields.set(input.id, field); render();
  }

  function bytes(value) {
    const text = atob(String(value).replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(String(value).length / 4) * 4, "="));
    return Uint8Array.from(text, (c) => c.charCodeAt(0));
  }
  function text(buffer) {
    let binary = "";
    for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
    return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  }
  // Accepts the server's `public_key` object or its inner `publicKey` options. Extensions
  // and null members are dropped.
  function options(publicKey) {
    const { extensions, ...rest } = publicKey?.publicKey ?? publicKey;
    return Object.fromEntries(Object.entries(rest).filter(([, value]) => value !== null && value !== undefined));
  }
  const descriptors = (list) => (list || []).map((c) => ({ type: c.type, id: bytes(c.id) }));
  async function passkeyGet(publicKey, signal, mode) {
    const o = options(publicKey);
    const request = { signal, publicKey: { ...o, challenge: bytes(o.challenge), allowCredentials: descriptors(o.allowCredentials) } };
    if (mode === "immediate") request.uiMode = "immediate";
    if (mode === "conditional") request.mediation = "conditional";
    const credential = await navigator.credentials.get(request);
    if (!credential) throw new DOMException("Passkey prompt cancelled", "NotAllowedError");
    const r = credential.response;
    return {
      id: credential.id, rawId: text(credential.rawId), type: credential.type,
      response: { authenticatorData: text(r.authenticatorData), clientDataJSON: text(r.clientDataJSON), signature: text(r.signature), userHandle: r.userHandle ? text(r.userHandle) : null },
      clientExtensionResults: {}
    };
  }
  async function passkeyCreate(publicKey, signal) {
    const o = options(publicKey);
    const credential = await navigator.credentials.create({ signal, publicKey: { ...o, challenge: bytes(o.challenge), user: { ...o.user, id: bytes(o.user.id) }, excludeCredentials: descriptors(o.excludeCredentials) } });
    if (!credential) throw new DOMException("Passkey prompt cancelled", "NotAllowedError");
    const r = credential.response;
    return {
      id: credential.id, rawId: text(credential.rawId), type: credential.type,
      response: { attestationObject: text(r.attestationObject), clientDataJSON: text(r.clientDataJSON), transports: typeof r.getTransports === "function" ? r.getTransports() : [] },
      clientExtensionResults: {}
    };
  }
  // Feature detection must be positive. A browser that ignores an unknown option
  // could otherwise open an ordinary, blocking prompt on every visit.
  async function passkeyModes() {
    const api = window.PublicKeyCredential;
    let capabilities;
    try { capabilities = await api.getClientCapabilities?.(); } catch { /* Older implementations. */ }
    let conditional = capabilities?.conditionalGet;
    if (conditional === undefined) {
      try { conditional = await api.isConditionalMediationAvailable?.(); } catch { /* Manual only. */ }
    }
    return { immediate: capabilities?.immediateGet === true, conditional: conditional === true };
  }
  // Keep unused options for a direct retry on browsers that require a fresh
  // user gesture. A manual click also takes over a pending automatic request
  // without replacing the server's one-use challenge or its browser binding.
  // start() resolves to {ceremony, public_key, expires_in}; finish(credential, started).
  function passkeyFlow(start, finish, create = false, cancel = async () => {}) {
    let kept = null, active = null, generation = 0;
    const discard = (started) => Promise.resolve(cancel(started)).catch(() => {});
    const current = (run) => {
      if (active !== run) throw new DOMException("Passkey prompt cancelled", "AbortError");
    };
    async function request(offer) {
      if (active && (!active.offer || active.finishing)) throw new DOMException("A passkey prompt is already open", "InvalidStateError");
      if (kept && Date.now() >= kept.until) { void discard(kept.started); kept = null; }
      const options = active?.options || kept || { at: Date.now() };
      kept = null;
      active?.controller.abort();
      const run = { offer, options, controller: new AbortController(), finishing: false };
      active = run;
      let expiry;
      try {
        if (!options.started) {
          options.pending ||= Promise.resolve(start());
          options.started = await options.pending;
          current(run);
          options.until = options.at + Math.min(240, options.started.expires_in ?? 240) * 1000;
        }
        const { started } = options, { signal } = run.controller;
        let credential;
        if (offer) {
          // Autofill can wait indefinitely, including after a server challenge expires.
          expiry = setTimeout(() => { if (active === run && !run.finishing) void flow.cancel(); }, options.until - Date.now());
          if (offer.immediate && !offer.input.value && !offer.input.form.contains(document.activeElement) && !document.hidden) {
            try { credential = await passkeyGet(started.public_key, signal, "immediate"); }
            catch (error) {
              current(run);
              if (!offer.conditional || error.name === "AbortError") throw error;
            }
          }
          if (!credential && offer.conditional) credential = await passkeyGet(started.public_key, signal, "conditional");
          if (!credential || Date.now() >= options.until) throw new DOMException("Passkey offer expired", "NotAllowedError");
        } else {
          credential = await (create ? passkeyCreate : passkeyGet)(started.public_key, signal);
        }
        current(run);
        run.finishing = true;
        const verify = () => finish(credential, started);
        return await (offer ? offer.selected(verify) : verify());
      } catch (error) {
        if (active === run && options.started && !run.finishing) {
          if (error?.name === "NotAllowedError") kept = options;
          else void discard(options.started);
        }
        throw error;
      } finally {
        clearTimeout(expiry);
        if (active === run) active = null;
      }
    }
    const flow = () => { generation += 1; return request(); };
    // Only a user-selected credential enters the page's normal busy/error state.
    // Polls, focus changes and dismissal must never reopen a chooser.
    flow.offer = async (input, selected, immediate = true) => {
      if (create || generation || document.hidden || input.readOnly || !passkeysAvailable()) return;
      const at = ++generation;
      const modes = await passkeyModes();
      if (at !== generation || input.readOnly || document.hidden || !(immediate && modes.immediate || modes.conditional)) return;
      try { await request({ input, selected, immediate: immediate && modes.immediate, conditional: modes.conditional }); }
      catch { /* Unavailable or dismissed suggestions leave manual sign-in untouched. */ }
    };
    flow.cancel = async () => {
      // A submitted verification can already have committed. Its caller must wait for
      // the result instead of presenting an untrue cancellation success.
      if (active?.finishing) return false;
      generation += 1;
      const suggesting = !!active?.offer;
      const options = kept || active?.options;
      active?.controller.abort();
      active = kept = null;
      if (options?.started) {
        const discarded = discard(options.started);
        if (!suggesting) await discarded;
      } else if (options?.pending) void options.pending.then(discard, () => {});
      return true;
    };
    Object.defineProperty(flow, "finishing", { get: () => active?.finishing === true });
    return flow;
  }
  const passkeysAvailable = () => !!window.PublicKeyCredential && isSecureContext && typeof navigator.credentials?.get === "function";
  const shellQuote = (s) => `'${s.replaceAll("'", "'\\''")}'`;

  window.RiAuth = Object.freeze({ base, get, post, inFlight, arm, guard, otp, passkeyGet, passkeyCreate, passkeyFlow, passkeysAvailable, shellQuote });
})();
