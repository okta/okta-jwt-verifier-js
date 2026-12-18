# Okta JWT Verifier for Node.js

[![npm version](https://img.shields.io/npm/v/@okta/jwt-verifier.svg?style=flat-square)](https://www.npmjs.com/package/@okta/jwt-verifier)
[![build status](https://img.shields.io/travis/okta/okta-oidc-js/master.svg?style=flat-square)](https://travis-ci.org/okta/okta-oidc-js)

This library verifies Okta access and ID tokens by fetching the public keys from the JWKS endpoint of the authorization server.

> This library is for Node.js applications and will not compile into a front-end application.  If you need to work with tokens in front-end applications, please see [okta-auth-js](https://github.com/okta/okta-auth-js).

Using Express?  Our [Express Resource Server Example](https://github.com/okta/samples-nodejs-express-4/tree/master/resource-server) will show you how to use this library in your Express application.

## Release Status

:heavy_check_mark: The current stable major version series is: `5.x`

| Version   | Status                           |
| -------   | -------------------------------- |
| `5.x`     | :heavy_check_mark: Stable        |
| `4.x`     | :warning: Maintenance            |
| `3.x`     | :warning: Retiring on 2025-01-31 |
| `2.x`     | :x: Retired                      |
| `1.x`     | :x: Retired                      |
| `0.x`     | :x: Retired                      |

The latest release can always be found on the [releases page][github-releases].

## Access Tokens

This library verifies Okta access tokens (issued by [Okta Custom Authorization servers](https://developer.okta.com/docs/concepts/auth-servers/#custom-authorization-server)) by fetching the public keys from the JWKS endpoint of the authorization server. If the access token is valid it will be converted to a JSON object and returned to your code. 

You can learn about [access tokens](https://developer.okta.com/docs/reference/api/oidc/#access-token), [scopes](https://developer.okta.com/docs/reference/api/oidc/#scopes) and [claims](https://developer.okta.com/docs/reference/api/oidc/#claims) in our [OIDC and OAuth 2.0 API Referece](https://developer.okta.com/docs/reference/api/oidc/).

> Okta Custom Authorization Servers require the [API Access Management](https://developer.okta.com/docs/concepts/api-access-management/) license.  If you are using Okta Org Authorization Servers (which don’t require API Access Management) you can manually validate against the /introspect endpoint ( https://developer.okta.com/docs/reference/api/oidc/#introspect ). 

For any access token to be valid, the following are asserted:
* Signature is valid (the token was signed by a private key which has a corresponding public key in the JWKS response from the authorization server).
* Access token is not expired (requires local system time to be in sync with Okta, checks the `exp` claim of the access token).
* The `aud` claim matches any expected `aud` claim passed to `verifyAccessToken()`.
* The `iss` claim matches the issuer the verifier is constructed with.
* Any custom claim validations that have been configured (see [Custom Claim Validation](#custom-claim-validation)).

To learn more about verification cases and Okta's tokens please read [Validate Access Tokens](https://developer.okta.com/docs/guides/validate-access-tokens/go/overview/). 

## ID Tokens

This library verifies Okta ID tokens (issued by [Okta Custom Authorization servers](https://developer.okta.com/docs/concepts/auth-servers/#custom-authorization-server) or [Okta Org Authorization Server](https://developer.okta.com/docs/concepts/auth-servers/#org-authorization-server)) by fetching the public keys from the JWKS endpoint of the authorization server. If the token is valid it will be converted to a JSON object and returned to your code. 

You can learn about [ID tokens](https://developer.okta.com/docs/reference/api/oidc/#id-token), [scopes](https://developer.okta.com/docs/reference/api/oidc/#scopes) and [claims](https://developer.okta.com/docs/reference/api/oidc/#claims) in our [OIDC and OAuth 2.0 API Referece](https://developer.okta.com/docs/reference/api/oidc/).

For any ID token to be valid, the following are asserted:
* Signature is valid (the token was signed by a private key which has a corresponding public key in the JWKS response from the authorization server).
* ID token is not expired (requires local system time to be in sync with Okta, checks the `exp` claim of the ID token).
* The `aud` claim matches the expected client ID passed to `verifyIdToken()`.
* The `iss` claim matches the issuer the verifier is constructed with.
* The `nonce` claim matches the expected nonce.
* Any custom claim assertions that have been configured.

To learn more about verification cases and Okta's tokens please read [Validate ID Tokens](https://developer.okta.com/docs/guides/validate-id-tokens/overview/). 

## Requirements

Node.js `>=22.12`. This library uses the global `fetch` and WebCrypto; it is not intended for browsers.

The package is ESM-only. CommonJS code can still load it with `require()`, which Node.js supports for ES modules from 22.12. The class is the `default` export:

```javascript
const { default: OktaJwtVerifier, Platform } = require('@okta/jwt-verifier');
```

## Upgrading

For information on how to upgrade between versions of the library, see UPGRADING.md

## How to use

```bash
npm install --save @okta/jwt-verifier
```

Create a verifier instance, bound to the issuer (authorization server URL):

```javascript
import OktaJwtVerifier from '@okta/jwt-verifier';

const oktaJwtVerifier = new OktaJwtVerifier({
  issuer: 'https://{yourOktaDomain}/oauth2/default' // required
});
```

### Verify access tokens

```javascript
oktaJwtVerifier.verifyAccessToken(accessTokenString, expectedAud)
.then(jwt => {
  // the token is valid (per definition of 'valid' above)
  console.log(jwt.claims);
})
.catch(err => {
  // a validation failed, inspect the error
});
```

The expected audience passed to `verifyAccessToken()` is required, and can be either a string (direct match) or an array of strings (the actual `aud` claim in the token must match one of the strings).

```javascript
// Passing a string for expectedAud
oktaJwtVerifier.verifyAccessToken(accessTokenString, 'api://default')
.then(jwt => console.log('token is valid') )
.catch(err => console.warn('token failed validation') );

oktaJwtVerifier.verifyAccessToken(accessTokenString, [ 'api://special', 'api://default'] )
.then(jwt => console.log('token is valid') )
.catch(err => console.warn('token failed validation') );
```

### Verify ID tokens

```javascript
oktaJwtVerifier.verifyIdToken(idTokenString, expectedClientId, expectedNonce)
.then(jwt => {
  // the token is valid (per definition of 'valid' above)
  console.log(jwt.claims);
})
.catch(err => {
  // a validation failed, inspect the error
});
```

The expected client ID passed to `verifyIdToken()` is required. Pass the `expectedNonce` if you sent a `nonce` in the authorization request: the nonce is only checked when you pass one.

> :warning: **ID tokens are not access tokens.** They are intended for the client application that initiated authentication, and must not be used to authorize requests to a resource server. If you are protecting an API, use `verifyAccessToken()`.

ID tokens are validated with `@okta/auth-foundation`'s `DefaultIDTokenValidator` (issuer, audience, HTTPS issuer, expiration, `iat` within a 5 minute window, nonce). To customize it, replace `OktaJwtVerifier.IDTokenValidator` with your own validator.

### Example return value of `verifyAccessToken` and `verifyIdToken`

The resolved value is an [`@okta/auth-foundation`](https://github.com/okta/okta-client-javascript) `JWT`, also exported from this package:

```javascript
jwt.header  // { typ: 'JWT', alg: 'RS256', kid: 'keyId' }
jwt.claims  // {
            //   ver: 1,
            //   jti: 'jti',
            //   iss: 'https://foobar.org/oauth2/default',
            //   aud: 'api://default',
            //   iat: 1657621175,
            //   exp: 1657624775,
            //   cid: 'cid',
            //   uid: 'uid',
            //   scp: [ 'openid', 'email', 'profile' ],
            //   sub: 'username@foobar.org'
            // }
jwt.rawValue  // 'base64-encoded token' (also jwt.toString())
```

## Custom Claims Assertions

For basic use cases, you can ask the verifier to assert a custom set of claims. For example, if you need to assert that this JWT was issued for a given client id:

```javascript
const verifier = new OktaJwtVerifier({
  issuer: 'https://{yourOktaDomain}/oauth2/default',
  clientId: '{clientId}'
  assertClaims: {
    cid: '{clientId}'
  }
});
```

Validation fails and an error is returned if the token does not have the configured claim.

For more complex use cases, you can ask the verifier to assert that a claim includes one or more values. This is useful for array type claims as well as claims that have space-separated values in a string.

You use the form: `<claim name>.includes` in the `assertClaims` object with an array of values to validate.

For example, if you want to assert that an array claim named `groups` includes (at least) `Everyone` and `Another`, you'd write code like this:

```javascript
const verifier = new OktaJwtVerifier({
  issuer: ISSUER,
  clientId: CLIENT_ID,
  assertClaims: {
    'groups.includes': ['Everyone', 'Another']
  }
});
```

If you want to assert that a space-separated string claim name `scp` includes (at least) `promos:write` and `promos:delete`, you'd write code like this:

```javascript
const verifier = new OktaJwtVerifier({
  issuer: ISSUER,
  clientId: CLIENT_ID,
  assertClaims: {
    'scp.includes': ['promos:write', 'promos:delete']
  }
});
```

The values you want to assert are always represented as an array (the right side of the expression). The claim that you're checking against (the left side of the expression) can have either an array (like `groups`) or a space-separated list in a string (like `scp`) as its value type.

NOTE: Currently, `.includes` is the only supported claim operator.

## Clock skew and tolerance

All time checks (`exp`, `nbf`) use `Platform.TimeCoordinator` from `@okta/auth-foundation`, which this package re-exports as `Platform`. By default the system clock is used with no tolerance. Both settings are process-wide:

```javascript
import { Platform } from '@okta/jwt-verifier';

// accept a token for up to 60 seconds past its `exp`, and an `nbf` up to 60 seconds in the future
Platform.TimeCoordinator.clockTolerance = 60;

// the local clock is known to be 5 seconds behind
Platform.TimeCoordinator.clockSkew = 5;
```

To replace the clock entirely (for example in tests), use `Platform.configure({ TimeCoordinator: myCoordinator })`.

NOTE: `Platform` is the same object that `@okta/auth-foundation` exports, so it is shared with any other code in your process that uses `@okta/auth-foundation`, and a change affects all of it.

## Custom JWKS URI

Custom JWKS URI can be provided. It's useful when JWKS URI cannot be based on Issuer URI:

```javascript
const verifier = new OktaJwtVerifier({
  issuer: 'https://{yourOktaDomain}',
  jwksUri: 'https://{yourOktaDomain}/oauth2/v1/keys'
});
```

## Caching & Rate Limiting

Signing keys are fetched, cached and rate limited by [`jwks-rsa`](https://github.com/auth0/node-jwks-rsa). Create one verifier instance and reuse it, rather than creating one per request.

* Keys are cached in memory, per verifier instance and by key ID, for one hour by default (`jwksCacheOptions.maxAge`).
* If a key ID is not in the cache, the JWKS endpoint is requested. To prevent a DoS when many unknown key IDs are sent, a limit of 10 requests per minute is enforced (`jwksCacheOptions.requestsPerMinute`). When it is exceeded, verification fails with an error named `JwksRateLimitError`. Cached keys are not affected.
* A key ID that is not in the JWKS fails with an error named `SigningKeyNotFoundError`.

```javascript
// All values are the defaults
const oktaJwtVerifier = new OktaJwtVerifier({
  issuer: 'https://{yourOktaDomain}/oauth2/default',
  jwksCacheOptions: {
    maxAge: 60 * 60 * 1000, // 1 hour
    requestsPerMinute: 10
  }
});
```

### Serving stale keys during an outage

By default, when a cached key has expired and the JWKS endpoint is unreachable, verification fails. To keep serving the last known key for a while longer, set `maxAgeFallback` (ms). Use `onStaleFallback` to log or emit a metric whenever this happens:

```javascript
const oktaJwtVerifier = new OktaJwtVerifier({
  issuer: 'https://{yourOktaDomain}/oauth2/default',
  jwksCacheOptions: {
    maxAgeFallback: 10 * 60 * 1000,
    onStaleFallback: (err, kid) => console.warn(`JWKS unavailable, serving stale key ${kid}`, err)
  }
});
```

This trades security for availability: if a key is revoked at the same time the endpoint goes down, it stays trusted for up to `maxAgeFallback`. Set it to your expected endpoint recovery time.

## HTTP configuration

JWKS requests use the global `fetch`. Two options customize how requests are made:

* `fetchImpl` - a custom `fetch` implementation (logging wrappers, test doubles, etc.)
* `dispatcher` - an [undici `Dispatcher`](https://undici.nodejs.org/#/docs/api/Dispatcher) for proxies, custom TLS, or connection pooling. It is passed to `fetch` as `fetch(url, { dispatcher })`. If `fetchImpl` is also set, it is called as `fetchImpl(url, { dispatcher })` and is responsible for honoring the `dispatcher`.

`dispatcher` requires the `undici` package, which is an optional peer dependency (`npm install undici`). Node's built-in `fetch` bundles its own copy of undici, so use an `undici` major version compatible with your Node.js version.

```javascript
import { ProxyAgent } from 'undici';

const verifier = new OktaJwtVerifier({
  issuer: 'https://{yourOktaDomain}/oauth2/default',
  dispatcher: new ProxyAgent('http://my-proxy:8080')
});
```

```javascript
import { Agent } from 'undici';

const verifier = new OktaJwtVerifier({
  issuer: 'https://{yourOktaDomain}/oauth2/default',
  dispatcher: new Agent({ connect: { ca: myCustomCa } })
});
```

```javascript
const verifier = new OktaJwtVerifier({
  issuer: 'https://{yourOktaDomain}/oauth2/default',
  fetchImpl: (url, init) => {
    console.log('fetching', url);
    return fetch(url, init);
  }
});
```

### Loading keys yourself

`getKeysInterceptor` supplies keys without a network request, for example from a local file. It is used when it returns a key matching the token's key ID. Otherwise (it returns no keys, or none matches), the JWKS endpoint is requested as usual.

```javascript
import { readFile } from 'node:fs/promises';

const verifier = new OktaJwtVerifier({
  issuer: 'https://{yourOktaDomain}/oauth2/default',
  getKeysInterceptor: async () => JSON.parse(await readFile('./jwks.json', 'utf8')).keys
});
```

## Testing
Set up a SPA and a Web App in your Okta org and testing environment variables by following the [Testing](https://github.com/okta/okta-oidc-js#testing) section in okta-oidc-js Monorepo's README.

**NOTE:** 

When creating a SPA in your Okta org, please make sure all `Implicit` checks have been checked in the `General Settings -> Application -> Allowed grant types` section.

Command for running unit test:
```
yarn test:unit
```

## Contributing
We welcome contributions to all of our open-source packages. Please see the [contribution guide](https://github.com/okta/okta-oidc-js/blob/master/CONTRIBUTING.md) to understand how to structure a contribution.

### Installing dependencies for contributions
We use [yarn](https://yarnpkg.com) for dependency management when developing this package:
```
yarn install
```
