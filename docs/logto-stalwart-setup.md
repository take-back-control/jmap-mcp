# Logto and Stalwart setup

## Requirements

- A public HTTPS hostname for jmap-mcp
- A Logto tenant with a public application and API resource
- A Stalwart server with JMAP enabled and an OIDC directory that trusts Logto
- An MCP client supporting streamable HTTP and OAuth 2.1

## Aligning identifiers

The following identifiers must remain aligned:

1. Create a Logto API resource whose indicator is the bare jmap-mcp origin,
   such as `https://jmap-mcp.your-domain.example`.
2. Create a public SPA/native Logto application. Put its client ID in
   `JMAP_MCP_DCR_CLIENT_ID`; no client secret is used by the DCR flow.
3. Register `https://jmap-mcp.your-domain.example/oauth/callback` as the Logto
   application's redirect URI.
4. Put every MCP client's callback URI in `JMAP_MCP_OAUTH_REDIRECT_URIS`.
   HTTPS and native private-use callbacks match exactly. Loopback HTTP
   callbacks match the configured host, path, and query while allowing the
   client to choose an ephemeral local port, as required by RFC 8252.
5. Configure Stalwart's OIDC directory to trust the same Logto issuer, accept
   the jmap-mcp origin as the token audience, and map the token's `username`,
   `email`, or `sub` claim to the mailbox principal.
6. Optional: add an `email` claim to the access token (Logto Console, Custom
   JWT). Without it jmap-mcp uses the username of the JMAP session as your
   address: as the default From of `reply_email` and `forward_email`, and for
   audit notes. If that username is empty, `set_audit_mailbox` fails.
7. Confirm that a Logto access token for the resource can discover a JMAP
   session directly:

   ```sh
   curl -H "Authorization: Bearer $ACCESS_TOKEN" \
     https://mail.your-domain.example/.well-known/jmap
   ```

The JWT `aud` value accepted by jmap-mcp and Stalwart must contain the exact
bare origin. `JMAP_MCP_RESOURCE_URL` accepts either the origin or an origin
ending in `/mcp`; jmap-mcp canonicalises it to the bare origin and advertises
`<origin>/mcp` through RFC 9728 metadata.
