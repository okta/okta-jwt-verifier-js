# Upgrading between versions of @okta/jwt-verifier

## Upgrading to the 5.x series

v5 replaces `njwt` with `@okta/auth-foundation` (token parsing and signature verification with WebCrypto) and makes JWKS requests with the platform `fetch`. `jwks-rsa` is still used for fetching, caching and rate limiting keys.

### Node.js 22.12 or newer is required

### `requestAgent` and `requestAgentOptions` are removed

Passing either option throws a `ConfigurationValidationError`. Node `http.Agent`s are not compatible with `fetch`. Use an [undici](https://undici.nodejs.org) `Dispatcher` instead (`undici` is an optional peer dependency):

```javascript
// v4
const verifier = new OktaJwtVerifier({ issuer, requestAgent: new HttpsProxyAgent('http://proxy:8080') });

// v5
import { ProxyAgent } from 'undici';
const verifier = new OktaJwtVerifier({ issuer, dispatcher: new ProxyAgent('http://proxy:8080') });
```

To supply your own `fetch` (test doubles, logging, non-undici proxies), use `fetchImpl`. See the README for details.

### `cacheMaxAge` and `jwksRequestsPerMinute` moved to `jwksCacheOptions`

Passing either v4 option throws a `ConfigurationValidationError` that names its replacement. Caching and rate limiting behave as they did in v4:

```javascript
// v4
new OktaJwtVerifier({ issuer, cacheMaxAge: 60 * 60 * 1000, jwksRequestsPerMinute: 10 });

// v5
new OktaJwtVerifier({ issuer, jwksCacheOptions: { maxAge: 60 * 60 * 1000, requestsPerMinute: 10 } });
```

`jwksCacheOptions` also accepts `maxAgeFallback` and `onStaleFallback`, which let a cached key be served for a while longer when the JWKS endpoint is down. See the README.

`getKeysInterceptor` is unchanged: it is used when it returns a key matching the token's `kid`, and otherwise the JWKS endpoint is requested.

### The returned `jwt` is an `@okta/auth-foundation` `JWT`

`verifyAccessToken` and `verifyIdToken` now resolve with a `JWT` instance (also exported from this package). Changes from v4:

* `jwt.claims`, `jwt.header` and `jwt.toString()` still work.
* `jwt.isExpired()` and `jwt.isNotBefore()` (functions) are removed. Signature, `exp` and `nbf` are verified before the token is returned, so a resolved `jwt` is already unexpired. `jwt.isExpired` and `jwt.isValid` are now getters (correct from `@okta/auth-foundation` 0.11.0).
* `jwt.rawValue`, `jwt.audience`, `jwt.issuer`, `jwt.subject`, `jwt.expirationTime`, etc. are new getters.
* Some error messages changed (for example a missing `kid`: `No KID specified`, and an unknown `kid`: `SigningKeyNotFoundError`).
* `JwksRateLimitError` and `SigningKeyNotFoundError` come from `jwks-rsa`. Match them by `err.name`.

### `verifyIdToken` uses `DefaultIDTokenValidator`

ID tokens are validated by `@okta/auth-foundation`'s `DefaultIDTokenValidator` (issuer, audience, HTTPS issuer, expiration, `iat` within a 5 minute window, nonce) after the signature is verified. It can be replaced with `OktaJwtVerifier.IDTokenValidator = myValidator`. Differences from v4:

* The nonce is only checked when you pass `expectedNonce`. v4 threw `expected nonce is required` if the token had a `nonce` and none was passed. **Always pass the nonce you sent in the authorization request.**
* `expectedClientId` is compared to `aud`. A missing or wrong one fails with `invalid audience (aud) claim`.
* The `iat` claim must be within 5 minutes of now, and the `aud` claim must be a string equal to the client id.
* Error messages differ (for example `nonce mismatch`).

### Clock skew and tolerance

`exp` and `nbf` are checked with `Platform.TimeCoordinator` from `@okta/auth-foundation`, re-exported here as `Platform`. As in v4 there is no tolerance by default. Set `Platform.TimeCoordinator.clockTolerance` (seconds) to allow for clock differences. See the README.

### The package is ESM-only

v5 ships only an ES module build. TypeScript types are generated from the source.

```javascript
// v4
const OktaJwtVerifier = require('@okta/jwt-verifier');

// v5, ESM
import OktaJwtVerifier from '@okta/jwt-verifier';

// v5, CommonJS: Node.js 22.12+ can require() an ES module. The class is the `default` export.
const { default: OktaJwtVerifier } = require('@okta/jwt-verifier');
```

## Upgrading to the 1.x series

### `expectedAud` is new and required 

The 0.x series `verifyAccessToken(tokenString)` is replaced by `verifyAccessToken(tokenString, expectedAud)`.

The `expectedAud` parameter is required, and must match the `aud` claim within the ticket.  

"api://default" is a common value for this claim if not set otherwise.

Additional validations are made (such as the `iss` claim must match the `issuer` given to the verifier), but they should always have been true and don't require additional configuration

### The `clientId` is no longer required

Access Tokens are not required to be bound to a clientId, so the requirement of passing a clientId to the `OktaJwtVerifier()` constructor has been removed.  You can pass the clientId and assert that any `cid` claim matches by using the "Custom Claims Assertions" as outlined in the README.
