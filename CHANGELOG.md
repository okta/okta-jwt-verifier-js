# 5.0.0

### Breaking

- Requires Node.js `>=22.12`
- ESM-only. CommonJS consumers can `require()` the package (Node.js `require(esm)`); the class is the `default` export
- Replaces `njwt` with `@okta/auth-foundation` (WebCrypto signature verification). `verifyAccessToken` and `verifyIdToken` resolve with an `@okta/auth-foundation` `JWT`. `jwks-rsa` is upgraded to `^4.1.0` and still fetches, caches and rate limits keys
- Removes `requestAgent` (and the previously deprecated `requestAgentOptions`). Use `dispatcher` or `fetchImpl`. Passing either throws
- Moves `cacheMaxAge` and `jwksRequestsPerMinute` to `jwksCacheOptions.maxAge` and `jwksCacheOptions.requestsPerMinute`. Passing the old options throws
- `verifyIdToken` validates with `@okta/auth-foundation`'s `DefaultIDTokenValidator` (replaceable via `OktaJwtVerifier.IDTokenValidator`). The nonce is only checked when `expectedNonce` is passed

### Features

- exports `Platform` (from `@okta/auth-foundation`); `exp` and `nbf` checks use `Platform.TimeCoordinator`, so `clockSkew` and `clockTolerance` apply
- adds `fetchImpl` and `dispatcher` (undici, optional peer dependency) options, used for JWKS requests
- adds `jwksCacheOptions`, including `maxAgeFallback` and `onStaleFallback` to serve a stale key while the JWKS endpoint is unavailable
- source converted to TypeScript

See UPGRADING.md.

# 4.0.2

- [#58](https://github.com/okta/okta-jwt-verifier-js/pull/56) - fix(deps): bump `jwks-rsa` to `^3.2.0` to consume patched `jose`
  - merged via [#61](https://github.com/okta/okta-jwt-verifier-js/pull/61)

- [#52](https://github.com/okta/okta-jwt-verifier-js/pull/56) - fix: type correction
  - merged via [#60](https://github.com/okta/okta-jwt-verifier-js/pull/60)

# 4.0.1

- [#52](https://github.com/okta/okta-jwt-verifier-js/pull/52) - fix: updates `jwks-rsa` signature type
  - merged via [#53](https://github.com/okta/okta-jwt-verifier-js/pull/53)

# 4.0.0

### Breaking

- [#47](https://github.com/okta/okta-jwt-verifier-js/pull/47) - **BREAKING CHANGE** `verifyAccessToken` and `verifyIdToken` no longer return an `njwt.Jwt` with setters (like `setIssuer` or `setSubject`). The resulting `jwt` is now frozen to prevent manipulation

### Features

- [#48](https://github.com/okta/okta-jwt-verifier-js/pull/48) - feat: adds `getKeysInterceptor` option from `jwks-rsa`

# 3.2.2

### Fixes

- [#46](https://github.com/okta/okta-jwt-verifier-js/pull/46) - Upgrades `njwt` version to `2.0.1` to pull in [CVE-2024-34273](https://www.cve.org/CVERecord?id=CVE-2024-34273) resolution

# 3.2.1

### Fixes

- [#45](https://github.com/okta/okta-jwt-verifier-js/pull/45) - freezes `njwt` version

# 3.2.0

### Features

- [#41](https://github.com/okta/okta-jwt-verifier-js/pull/41) - adds jwt `aud` as array support
  - resolves [#40](https://github.com/okta/okta-jwt-verifier-js/pull/40)

# 3.1.0

### Other

- [#37](https://github.com/okta/okta-jwt-verifier-js/pull/37) - upgrades jwks-rsa dependencies

# 3.0.1

### Fixes

- [#28](https://github.com/okta/okta-jwt-verifier-js/pull/25) - Fix for deprecated option `requestAgentOptions` in favor of `requestAgent` (via jwks-rsa)
  - More info: https://github.com/auth0/node-jwks-rsa/blob/master/CHANGELOG.md#request-agent-options

# 3.0.0

### Breaking Changes

- Increases minimum Node version to 14

### Other

- [#25](https://github.com/okta/okta-jwt-verifier-js/pull/25) 
  - Updates njwt and jwks-rsa versions to address security vulnerability in shared sub dependency (jsonwebtoken)
  - Resolves https://github.com/okta/okta-jwt-verifier-js/issues/21

# 2.6.0

### Features

- [#12](https://github.com/okta/okta-jwt-verifier-js/pull/12) - Passes requestAgentOptions through to the jwks-rsa library

### Fixes

- [#8](https://github.com/okta/okta-jwt-verifier-js/pull/8) - Fixes error on `jwt.isExpired()` invocation

### Other

- [#11](https://github.com/okta/okta-jwt-verifier-js/pull/11) - Updates njwt dependency to 1.2.0 for security fixes
- [#10](https://github.com/okta/okta-jwt-verifier-js/pull/10) - Updates lib.d.ts

# 2.3.0

### Features

- [#708](https://github.com/okta/okta-oidc-js/pull/708) - Adds support for custom JWKS URI when it cannot be constructed from issuer URI

# 2.2.0

### Other

- [#1012](https://github.com/okta/okta-oidc-js/pull/1012) Removes @okta/configuration-validation dependency

# 2.1.0

### Other

- [#979](https://github.com/okta/okta-oidc-js/pull/979) - Adds TypeScript type declaration file. Configured eslint and tsd

# 2.0.1

### Other

- [#952](https://github.com/okta/okta-oidc-js/pull/952) - Updates configuration-validation dependency to 1.0.0
- [#953](https://github.com/okta/okta-oidc-js/pull/963) - Fixes security vulnerability in jwks-rsa dependency

# 2.0.0

### Features

- [#951](https://github.com/okta/okta-oidc-js/pull/951) - Adds verifyIdToken()

### Breaking Changes

- [#951](https://github.com/okta/okta-oidc-js/pull/951) - Verifier will throw error "No KID specified" if no KID is present in the JWT header

# 1.0.1

- [#935](https://github.com/okta/okta-oidc-js/pull/935) Updates jwks-rsa version for security fixes

# 1.0.0
### Features
- [`9d76c9f`](https://github.com/okta/okta-oidc-js/commit/9d76c9f952506d3a51bb912a87a8da592dd7201d) - Adds verifications to verifyAccessToken() [#481](https://github.com/okta/okta-oidc-js/pull/481)

### Fixes
- [`2f2d39f`](https://github.com/okta/okta-oidc-js/commit/2f2d39fd27f88f43c20e5f0e568e428ce7e7ea74) - Removes check of client_id from access tokens [#477](https://github.com/okta/okta-oidc-js/pull/477)
- [`0d5afa7`](https://github.com/okta/okta-oidc-js/commit/0d5afa7854d0d5653b8541ebe68de6099a841c12) - Updates dev deps to remove vulns [#484](https://github.com/okta/okta-oidc-js/pull/484)

# 0.0.16

### Features

- [`213e092`](https://github.com/okta/okta-oidc-js/commit/213e092c1f26d7f818a7e838c5b7eb996d9c9e3d) - Added support for an includes operator for assertClaims [#436](https://github.com/okta/okta-oidc-js/pull/436)

# 0.0.15

### Fixes

- [`7fc3ebf`](https://github.com/okta/okta-oidc-js/pull/450/commits/7fc3ebfde56ac0defbd6a0587d7e48edcbd80634) - Pins jkws-rsa at 1.4.0 to work around a dependency problem (see #448 )

# 0.0.14

### Other

- [`2945461`](https://github.com/okta/okta-oidc-js/pull/338/commits/294546166a41173b699579d7d647ba7d5cab0764) - Updates `@okta/configuration-validation` version.

# 0.0.13

### Features

- [`1ae19d1`](https://github.com/okta/okta-oidc-js/pull/320/commits/1ae19d1c08ecc41a1f31ee617ea6580c6f9804d5) - Adds configuration validation for `issuer` and `clientId` when passed into the verifier.

### Other

- [`3582f25`](https://github.com/okta/okta-oidc-js/pull/318/commits/3582f259cf74dbb45b6eed673065c2d3c03e9db3) - Rely on shared environment configuration from project root.
- [`c37b9cf`](https://github.com/okta/okta-oidc-js/pull/326/commits/c37b9cf483e17720b233800b8b5609c3383b8167) - Updates the TCK version to support new integration tests.
- [`c8b7ab5a`](https://github.com/okta/okta-oidc-js/commit/c8b7ab5aacecf5793efb6a626c0a24a78147ded9#diff-b8cfe5f7aa410fb30a335b09346dc4d2) - Migrate dependencies to project root utilizing [yarn workspaces](https://yarnpkg.com/lang/en/docs/workspaces/).
- [`6b6aca4`](https://github.com/okta/okta-oidc-js/pull/293/commits/6b6aca40787a99e021e8e06ea2f92628b9cc8855) - Migrates mocha tests to jest.
- [`0a504a6`](https://github.com/okta/okta-oidc-js/pull/223/commits/0a504a6a6d91b1c7586a48623eab3d7b0a1b926c) - Add note that this library is only for NodeJS
