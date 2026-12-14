# Okta setup (SAML sign-in and SCIM provisioning)

This guide connects the gateway to Okta: users sign in with SAML 2.0 and get a gateway access token, and Okta provisions and deprovisions them over SCIM. It was tested end to end against an Okta org and a staging gateway on 2026-11-28, running a build of `main` from 2026-11-24 (commit `a10a057`, before the 0.14.0 release); it was not repeated on any release, and SAML, SCIM and token handling have changed since (see CHANGELOG.md). The gateway side of each feature is described in [GATEWAY.md](GATEWAY.md#saml-sign-in) ([SCIM](GATEWAY.md#scim-user-provisioning), [access tokens](GATEWAY.md#access-tokens-for-ides-and-scripts)); this page covers the Okta side and how the two fit.

Placeholders used below:

| Placeholder | Meaning |
|---|---|
| `<gateway>` | the gateway's public host name, for example `gw.corp.example` |
| `<okta-org>` | your Okta org URL, for example `https://corp.okta.com` |
| `<okta-issuer>` | the app's Identity Provider Issuer, shown by Okta (usually `http://www.okta.com/<id>`) |
| `<okta-sso-url>` | the app's Identity Provider Single Sign-On URL, shown by Okta |

## 1. Create the SAML app in Okta

In the Okta admin console, go to **Applications > Create App Integration > SAML 2.0** and set:

| Okta field | Value |
|---|---|
| Single sign-on URL | `https://<gateway>/saml/acs` (check **Use this for Recipient URL and Destination URL**) |
| Audience URI (SP Entity ID) | `https://<gateway>/saml/metadata` |
| Name ID format | `EmailAddress` (the gateway's default `saml.name_id_format`; it refuses any other format) |
| Application username | `Email` |
| Response / Assertion signature | `Signed`, algorithm `RSA-SHA256` (SHA-1 is refused by the gateway) |
| Assertion encryption | `Unencrypted` (the gateway refuses encrypted assertions) |
| Attribute statement | Name `email`, value `user.email` (optional, for reference) |
| Group attribute statement | Name `groups`, filter **Matches regex** `.*` |

Leave single logout off: the gateway has no logout endpoint. Okta's "legacy" attribute statements work; the group statement must send the groups as an attribute named `groups`, matching `groups_attribute` in the gateway config.

When the app is saved, open **Sign On > View SAML setup instructions** (or the metadata) and note the **Identity Provider Issuer** (`<okta-issuer>`), the **Identity Provider Single Sign-On URL** (`<okta-sso-url>`) and download the **X.509 certificate** as a PEM file. The certificate is public, but check you have the signing certificate of this app, not another one.

## 2. Configure the gateway

Put the certificate on the gateway host (for example `/etc/agentsec/okta-signing.pem`) and the SCIM secret in a file readable only by the gateway user. Generate the secret yourself, at least 32 characters, for example `openssl rand -hex 32`, and never commit it or paste it into a chat or ticket.

```yaml
saml:
  idp_entity_id: <okta-issuer>
  idp_sso_url: <okta-sso-url>
  idp_cert: /etc/agentsec/okta-signing.pem
  sp_entity_id: https://<gateway>/saml/metadata
  acs_url: https://<gateway>/saml/acs
  groups_attribute: groups
  token_ttl_days: 1              # tokens from SAML sign-in last 24 hours
scim:
  token: file:/run/secrets/scim_token   # the same secret you paste into Okta
  store: /var/lib/agentsec/scim-okta.db
tokens:
  store: /var/lib/agentsec/tokens.db
identity:
  allowed_groups: [engineering, support]
```

Notes:

- `allowed_groups` must match the **Okta group names** exactly as Okta sends them in the `groups` attribute (here `engineering` and `support`). Okta's built-in `Everyone` group is sent too, but a user who is only in `Everyone` gets 403 forbidden. Create the groups in Okta and put each user in one before testing. The per-group policies the gateway applies are keyed by the same names.
- If you switch an existing gateway from another IdP to Okta, point `scim.store` at a new file. Users provisioned by the old IdP have different SCIM ids, and Okta may otherwise link its user to an existing record.
- Keep a copy of the old config before editing it, and run `agentsec serve --config gateway.yaml --check` before restarting.

## 3. Turn on SCIM provisioning in Okta

On the app's **General** tab, edit **App Settings** and enable **SCIM provisioning**. Then on **Provisioning > Integration**:

| Okta field | Value |
|---|---|
| SCIM connector base URL | `https://<gateway>/scim/v2` |
| Unique identifier field for users | `userName` |
| Supported provisioning actions | **Push New Users** and **Push Profile Updates** only (no Import, no Push Groups: the gateway serves `Users` only, groups come from the SAML sign-in) |
| Authentication Mode | **HTTP Header**, Authorization `Bearer` with the SCIM secret |

Press **Test Connector Configuration**; it should succeed. A wrong or missing secret gets 401 from the gateway. Save.

Then on **Provisioning > To App**, enable **Create Users**, **Update User Attributes** and **Deactivate Users**, and leave **Sync Password** off (the gateway stores no passwords).

## 4. Assign users and sign in

Assign users (or a group) to the app. Okta pushes each new user over SCIM; the Okta system log shows "Push new user" with SUCCESS.

**Check the Username field on the assignment form before saving.** The form can prefill the username of the last user you assigned, or a value from browser autofill, so the new user's push lands on someone else's record. If that happens, unassign both users, move the SCIM store aside, restart the gateway and assign them again, retyping each username. Re-creating a user does not lift a gateway disable (from `POST /sessions/revoke`, `agentsec token offboard`, or the deactivation when you unassigned them): run `agentsec token enable --config gateway.yaml --user <name>` for each user you mean to let back in.

A user signs in by opening `https://<gateway>/saml/login`. **Always start there**, not from the Okta dashboard tile or a bookmarked Okta URL: the gateway accepts SP-initiated sign-in only, and `/saml/login` sets a short-lived cookie (5 minutes) that the answer must match. A sign-in started anywhere else is refused with "sign-in this browser did not start". A link to `/saml/login` on another site (a wiki, a chat in the browser, an Okta bookmark tile) first shows a page with a link to continue; click it to sign in. After sign-in, the page shows a new access token once.

## 5. Token behaviour

- A token from SAML sign-in expires 24 hours after sign-in (`token_ttl_days: 1`). The user signs in at `/saml/login` again for a new one.
- There is no sign-out endpoint and no single logout. To end access now, revoke the user's tokens on the gateway host:

  ```bash
  agentsec token revoke --config gateway.yaml --user <user email>
  ```

  The revoked token gets 401 at once.
- Unassigning the user in Okta (or deactivating them) sends a SCIM deactivate, and the gateway revokes all their tokens: the old token gets 401, and a new sign-in gets 403 `user_deprovisioned`.
- Removing a user from every allowed group stops new sign-ins (403), but a token they already hold keeps its groups until it expires or is revoked. Revoke it if access must end now.

## Troubleshooting

| Symptom | Cause |
|---|---|
| 403 forbidden after sign-in | The user is in none of `allowed_groups` (often only in `Everyone`), or the group attribute is not named `groups`. |
| "sign-in this browser did not start" | Sign-in was not started at `/saml/login`, or took longer than 5 minutes. |
| 401 on sign-in | Signature, issuer, audience or time check failed: compare `<okta-issuer>`, the certificate and the URLs with the config. The audit log records the reason. |
| Okta "Test Connector Configuration" fails with 401 | The secret in Okta and the gateway's `scim.token` file differ. |
| One user's push updates another user | The assignment form's prefilled username was saved. See section 4. |
