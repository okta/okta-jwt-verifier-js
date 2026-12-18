/*!
 * Copyright (c) 2017-Present, Okta, Inc. and/or its affiliates. All rights reserved.
 * The Okta software accompanied by this notice is provided pursuant to the Apache License, Version 2.0 (the "License.")
 *
 * You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *
 * See the License for the specific language governing permissions and limitations under the License.
 */

import {
  JWT,
  JWTError,
  Platform,
  IDTokenValidator,
  DefaultIDTokenValidator,
  type PlatformDependencies,
  type TimeCoordinator
} from '@okta/auth-foundation';
import { ConfigurationValidationError } from './errors.ts';
import { createFetchImplementation } from './fetch.ts';
import { createKeyResolver } from './jwks.ts';
import {
  assertClientId,
  verifyAssertedClaims,
  verifyAudience,
  verifyIssuer,
  type Claims,
  type ExpectedAudience
} from './claims.ts';
import {
  assertIssuer,
  assertJwksCacheOptions,
  assertNoRemovedOptions,
  type JwksCacheOptions,
  type VerifierOptions
} from './options.ts';

export type { VerifierOptions, JwksCacheOptions, ExpectedAudience, PlatformDependencies, TimeCoordinator };
/**
 * `Platform` is `@okta/auth-foundation`'s registry of platform dependencies. All time math in this library uses
 * `Platform.TimeCoordinator`, so its `clockSkew` and `clockTolerance` apply to `exp` and `nbf` checks.
 * @example
 * Platform.TimeCoordinator.clockTolerance = 60;
 */
export { ConfigurationValidationError, JWT, Platform };

const SUPPORTED_ALG = 'RS256';

export default class OktaJwtVerifier {
  /**
   * Validates ID tokens (see `verifyIdToken`). Defaults to `@okta/auth-foundation`'s `DefaultIDTokenValidator`.
   * @example
   * OktaJwtVerifier.IDTokenValidator = customValidator;
   */
  static IDTokenValidator: IDTokenValidator = DefaultIDTokenValidator;

  readonly claimsToAssert: Claims;
  readonly issuer: string;
  readonly jwksUri: string;
  readonly #testing: VerifierOptions['testing'];
  readonly #resolveKey: (kid: string) => Promise<CryptoKey>;

  constructor (options: VerifierOptions = {} as VerifierOptions) {
    // Assert configuration options exist and are well-formed (not necessarily correct!)
    assertNoRemovedOptions(options);
    assertJwksCacheOptions(options.jwksCacheOptions);
    assertIssuer(options.issuer, options.testing);
    if (options.clientId) {
      assertClientId(options.clientId);
    }

    this.claimsToAssert = options.assertClaims || {};
    this.issuer = options.issuer;
    this.jwksUri = options.jwksUri ? options.jwksUri : options.issuer + '/v1/keys';
    this.#testing = options.testing;
    this.#resolveKey = createKeyResolver({
      jwksUri: this.jwksUri,
      fetchImpl: createFetchImplementation(options),
      getKeysInterceptor: options.getKeysInterceptor,
      ...options.jwksCacheOptions,
    });
  }

  /**
   * Verifies signature (RS256 only), `exp` and `nbf`. Shared by access and ID token verification.
   */
  async #verifyJwt (tokenString: string): Promise<JWT> {
    const jwt = new JWT(tokenString);

    if (jwt.header.alg !== SUPPORTED_ALG) {
      throw new JWTError(`Unsupported jwt signing algorithm: ${jwt.header.alg}`);
    }
    if (!jwt.header.kid) {
      throw new JWTError('No KID specified');
    }

    // the key is imported for RS256, so a token claiming another `alg` is rejected above and cannot downgrade
    if (!await jwt.verifySignature(await this.#resolveKey(jwt.header.kid))) {
      throw new JWTError('Signature verification failed');
    }

    // All time math goes through Platform.TimeCoordinator, so its `clockSkew` and `clockTolerance` apply. The
    // tolerance is lenient here: a token is only expired once `now` is more than `clockTolerance` past `exp`.
    const now = Platform.TimeCoordinator.now();
    const { exp, nbf } = jwt.claims;
    if (typeof exp === 'number' && now.isAfter(exp)) {
      throw new JWTError('Jwt is expired');
    }
    if (typeof nbf === 'number' && now.isBefore(nbf)) {
      throw new JWTError('Jwt not active yet');
    }

    return jwt;
  }

  /**
   * Primary method for resource servers: verifies an access token.
   * Checks signature, expiration, audience, issuer and any `assertClaims`.
   */
  async verifyAccessToken (accessTokenString: string, expectedAudience?: ExpectedAudience): Promise<JWT> {
    const jwt = await this.#verifyJwt(accessTokenString);
    verifyAudience(expectedAudience, jwt.claims.aud);
    verifyIssuer(this.issuer, jwt.claims.iss);
    verifyAssertedClaims(this.claimsToAssert, jwt.claims);
    return jwt;
  }

  /**
   * Verifies an ID token with `OktaJwtVerifier.IDTokenValidator`. ID tokens are intended for the client that
   * initiated authentication; do NOT use them to authorize requests to a resource server. Use
   * `verifyAccessToken` for that.
   */
  async verifyIdToken (idTokenString: string, expectedClientId: string, expectedNonce?: string): Promise<JWT> {
    const jwt = await this.#verifyJwt(idTokenString);
    verifyIssuer(this.issuer, jwt.claims.iss);
    OktaJwtVerifier.IDTokenValidator.validate(jwt, new URL(this.issuer), expectedClientId, {
      nonce: expectedNonce,
      allowHTTP: !!this.#testing?.disableHttpsCheck,
    });
    verifyAssertedClaims(this.claimsToAssert, jwt.claims);
    return jwt;
  }
}
