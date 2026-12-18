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

import type { Dispatcher } from 'undici';
import type { JSONWebKey, SigningKey } from 'jwks-rsa';
import { ConfigurationValidationError } from './errors.ts';

const findDomainURL = 'https://bit.ly/finding-okta-domain';

export interface JwksCacheOptions {
  /** How long (ms) a signing key is cached. Default: 3600000 (1 hour). */
  maxAge?: number;
  /**
   * Max number of JWKS requests per minute. Applies to cache misses (e.g. an unknown `kid`); when exceeded,
   * verification fails with a `JwksRateLimitError`. Default: 10.
   */
  requestsPerMinute?: number;
  /**
   * Extra time (ms) a cached key may still be served after `maxAge` when the JWKS endpoint is unreachable.
   * Not set by default. This trades security for availability: a revoked key stays trusted for this long
   * if the endpoint goes down at the same time.
   */
  maxAgeFallback?: number;
  /** Called when a stale key was served because of `maxAgeFallback`, e.g. to emit a metric or log a warning. */
  onStaleFallback?: (err: Error, kid: string | null | undefined, staleKey: SigningKey) => void;
}

export interface VerifierOptions {
  issuer: string;
  /** Only used to check for the `{clientId}` placeholder */
  clientId?: string;
  /** Claims to assert on verified tokens, e.g. `{ cid: '{clientId}', 'groups.includes': ['Everyone'] }` */
  assertClaims?: Record<string, unknown>;
  jwksUri?: string;
  /** Custom `fetch` implementation used for JWKS requests. Defaults to global `fetch`. */
  fetchImpl?: typeof fetch;
  /** `undici` Dispatcher (proxy, custom TLS, pooling). Passed to fetch as `{ dispatcher }`. */
  dispatcher?: Dispatcher;
  /** Tunes caching and rate limiting of JWKS requests. */
  jwksCacheOptions?: JwksCacheOptions;
  /**
   * Supplies keys without a network request, e.g. from a local file. Used when it returns a key matching the
   * token's `kid`; otherwise the JWKS endpoint is requested.
   */
  getKeysInterceptor?: () => Promise<JSONWebKey[]>;
  testing?: {
    disableHttpsCheck?: boolean;
  };
}

export const assertIssuer = (issuer: string | undefined, testing: VerifierOptions['testing'] = {}): void => {
  const isHttps = new RegExp('^https://');
  const hasDomainAdmin = /-admin.(okta|oktapreview|okta-emea).com/;
  const copyMessage = 'You can copy your domain from the Okta Developer ' +
    'Console. Follow these instructions to find it: ' + findDomainURL;

  if (testing.disableHttpsCheck) {
    const httpsWarning = 'Warning: HTTPS check is disabled. ' +
      'This allows for insecure configurations and is NOT recommended for production use.';
    /* eslint-disable-next-line no-console */
    console.warn(httpsWarning);
  }

  if (!issuer) {
    throw new ConfigurationValidationError('Your Okta URL is missing. ' + copyMessage);
  } else if (!testing.disableHttpsCheck && !issuer.match(isHttps)) {
    throw new ConfigurationValidationError(
      'Your Okta URL must start with https. ' +
      `Current value: ${issuer}. ${copyMessage}`
    );
  } else if (issuer.match(/{yourOktaDomain}/)) {
    throw new ConfigurationValidationError('Replace {yourOktaDomain} with your Okta domain. ' + copyMessage);
  } else if (issuer.match(hasDomainAdmin)) {
    throw new ConfigurationValidationError(
      'Your Okta domain should not contain -admin. ' +
      `Current value: ${issuer}. ${copyMessage}`
    );
  }
};

const REMOVED_OPTIONS: Record<string, string> = {
  requestAgent: 'use `dispatcher` (an undici Dispatcher, e.g. ProxyAgent) or `fetchImpl` instead',
  requestAgentOptions: 'use `dispatcher` (an undici Dispatcher, e.g. ProxyAgent) or `fetchImpl` instead',
  cacheMaxAge: 'use `jwksCacheOptions.maxAge` instead',
  jwksRequestsPerMinute: 'use `jwksCacheOptions.requestsPerMinute` instead',
};

/** Throws a migration error for v4 options that no longer exist. */
export const assertNoRemovedOptions = (options: object): void => {
  for (const [name, hint] of Object.entries(REMOVED_OPTIONS)) {
    if ((options as Record<string, unknown>)[name] !== undefined) {
      throw new ConfigurationValidationError(
        `The \`${name}\` option was removed in v5: ${hint}. See UPGRADING.md.`
      );
    }
  }
};

/** `jwksCacheOptions` must be an object; its numbers positive and finite, and `onStaleFallback` a function. */
export const assertJwksCacheOptions = (jwksCacheOptions?: JwksCacheOptions): void => {
  if (jwksCacheOptions === undefined) {
    return;
  }
  if (jwksCacheOptions === null || typeof jwksCacheOptions !== 'object' || Array.isArray(jwksCacheOptions)) {
    throw new ConfigurationValidationError('`jwksCacheOptions` must be an object');
  }
  for (const name of ['maxAge', 'requestsPerMinute', 'maxAgeFallback'] as const) {
    const value = jwksCacheOptions[name];
    if (value !== undefined && !(typeof value === 'number' && Number.isFinite(value) && value > 0)) {
      throw new ConfigurationValidationError(
        `\`jwksCacheOptions.${name}\` must be a positive number. Current value: ${value}`
      );
    }
  }
  const { onStaleFallback } = jwksCacheOptions;
  if (onStaleFallback !== undefined && typeof onStaleFallback !== 'function') {
    throw new ConfigurationValidationError('`jwksCacheOptions.onStaleFallback` must be a function');
  }
};
