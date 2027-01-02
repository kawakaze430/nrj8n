# R03-F55 Embedded white-label iPaaS SDK — implementation and evidence

The original PR persisted bearer JWTs and a snippet containing the token, accepted caller raw OAuth access tokens and quota counts, did not bind tokens to customer/origin/registration/actor/scope/expiry, silently admitted undeclared DAG endpoints, and did not ship an actual SDK. The replacement provides:

- trusted host-app/customer registration (Twenty, Chatwoot, Formbricks or approved ISV), native project administrator plus explicit configured account and per-customer grants; no caller quota or origin override;
- short-lived, scoped Ed25519 token with issuer, audience, exact tenant/workspace/customer/registration/actor/origin and per-action grants. PostgreSQL persists only session evidence (no bearer). Every use checks active registration, session and signed live host identity decision;
- pinned HTTPS OAuth authorization and token endpoints, exact callback origin, one-time state digest and encrypted S256 PKCE verifier, native credential-vault bridge receipt. Code exchange occurs once; ambiguous acknowledgement can recover only via the scoped native vault lookup. Browser responses never contain native OAuth access/refresh tokens or native vault IDs;
- immutable per-customer PG registrations, sessions, OAuth evidence, connections, UTC monthly quota and invocation reservation. Actual F01 compiler adapter validates graph and credential scope and provides server-derived cost; concurrency-safe reservation and topic-scoped durable native dispatch. Dispatch accepts only an exact scoped signed receipt; pending is not execution success; revoked customer credentials cannot compile or dispatch;
- browser ESM WebComponent and dependency-free React adapter, real nodes/edges builder and parameter editing, OAuth popup and connection manager, native compilation, queue and status. Native host API uses session-based admin routes and strict CORS + short-lived signed bearer client routes, never cookie auth for external client bearer requests.

## Host integration

Copy the reviewed file `packages/frontend/editor-ui/public/static/nrj8n-embed-sdk.mjs` into the host app's own build. The browser receives a short-lived token via the host's authenticated backend; signing keys and native OAuth tokens remain server-side. Keep the client instance stable and request a fresh scoped token when needed.

```jsx
import React from 'react';
import { Nrj8nEmbedClient, createNrj8nReactEmbed } from './nrj8n-embed-sdk.mjs';

const Embed = createNrj8nReactEmbed(React);
const client = new Nrj8nEmbedClient({
  baseUrl: 'https://automation.example.com/',
  projectId: 'native-project-id',
  registrationId: '<registered-customer-uuid>',
  getToken: async () => {
    const response = await fetch('/internal/embed-session', { credentials: 'same-origin' });
    if (!response.ok) throw new Error('Unauthorized');
    return (await response.json()).token;
  },
});
export function Automations() {
  return <Embed client={client} brandName="Customer automations" />;
}
```

The host-owned backend endpoint in this example must authenticate the actual customer identity and request `issue` from the native administrator API for that customer's preconfigured registration and allowed scopes. It must never trust browser-provided actor or customer assertions. The same SDK can be used outside React: register the element with `registerNrj8nEmbed()` and call `element.configure({client, brandName})` on the element. On the exact HTTPS registered host OAuth callback route, call `handleEmbedOAuthCallback()` from the same module; it clears the URL query and broadcasts only the authorization code and unpredictable state on the same origin.

## Required deployment configuration and remaining gates

Set server-controlled `NRJ8N_EMBED_AUTHORITY` configuration with Ed25519 issuer/trusted key IDs, encryption key env reference, scoped tenant/customer profiles and admin/worker/actor grants, allowed HTTPS origins and native provider profiles, and a signed native bridge URL. Bridge operations authorize, oauth-store, oauth-lookup, oauth-revoke, compile, dispatch must use secure R08/native credentials and the existing F01 compiler and dispatch registry; no competing canonical engine. Signed bridge responses bind registration, tenant, workspace, customer, actor, purpose and exact request digest. Vault lookup must be idempotent on operation ref, dispatch must independently revalidate authorization, active credential scope and DLP and deduplicate the same operation. Deploy workers for dispatchNext and revokeNext; no public worker endpoints. Configure separate callback for each allowed origin. No provider credentials or tokens belong in Git.

CI: old isolated assertions preserved, real Ed25519 grant and OAuth transport fixture, dedicated real PostgreSQL tenant/credential/atomic quota/receipt tests, actual authenticated host API/CORS tests, and dependency-free SDK script. Local machine verified 500 actual SDK mock-transport operations, 4 rejection cases and React adapter; full local toolchain unavailable, hosted verification pending.

Remaining production acceptance: actual R26/R21/R22/other host server integration and credential-vault/F01 bridge endpoints, real provider OAuth app and callback, durable worker scheduler, browser visual/keyboard/React integration tests and cross-tenant penetration test, end-to-end metering reconciliation and SLA. No live provider data or deployment success is claimed. Not merge-ready.
