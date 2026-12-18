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

import jwksClient, { type JSONWebKey, type SigningKey } from 'jwks-rsa';
import { JWTError } from '@okta/auth-foundation';

export const DEFAULT_CACHE_MAX_AGE = 60 * 60 * 1000;
export const DEFAULT_REQUESTS_PER_MINUTE = 10;
const REQUEST_TIMEOUT = 30 * 1000;

export interface KeyResolverOptions {
  jwksUri: string;
  fetchImpl: typeof fetch;
  getKeysInterceptor?: () => Promise<JSONWebKey[]>;
  /** How long (ms) a key is cached */
  maxAge?: number;
  /** Max JWKS requests per minute (applies to cache misses) */
  requestsPerMinute?: number;
  /** Extra time (ms) a cached key may be served after `maxAge` when the JWKS endpoint is unreachable */
  maxAgeFallback?: number;
  onStaleFallback?: (err: Error, kid: string | null | undefined, staleKey: SigningKey) => void;
}

const RSA_PKCS1_SHA256 = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' } as const;

/** Imports an SPKI PEM public key (what jwks-rsa returns) as a verification-only `CryptoKey`. */
async function importPublicKey (pem: string): Promise<CryptoKey> {
  const der = Buffer.from(pem.replace(/-----(BEGIN|END) PUBLIC KEY-----|\s/g, ''), 'base64');
  try {
    return await crypto.subtle.importKey('spki', der, RSA_PKCS1_SHA256, false, ['verify']);
  } catch {
    throw new JWTError('Unsupported signing key');
  }
}

/**
 * Returns a function that resolves a `kid` to a `CryptoKey`. Fetching, caching, rate limiting and
 * `getKeysInterceptor` are handled by `jwks-rsa`.
 */
export function createKeyResolver (options: KeyResolverOptions): (kid: string) => Promise<CryptoKey> {
  const { jwksUri, fetchImpl } = options;
  const client = jwksClient({
    jwksUri,
    // use the configured `fetch` (and so `dispatcher`) instead of jwks-rsa's http client
    fetcher: async (uri) => {
      const response = await fetchImpl(uri, {
        headers: { Accept: 'application/json' },
        redirect: 'manual',
        signal: AbortSignal.timeout(REQUEST_TIMEOUT)
      });
      if (!response.ok) {
        throw new Error(`Unable to fetch JWKS from ${uri}: HTTP ${response.status}`);
      }
      return response.json();
    },
    cache: true,
    cacheMaxAge: options.maxAge ?? DEFAULT_CACHE_MAX_AGE,
    cacheMaxEntries: 3,
    cacheMaxAgeFallback: options.maxAgeFallback,
    onStaleCacheFallback: options.onStaleFallback,
    rateLimit: true,
    jwksRequestsPerMinute: options.requestsPerMinute ?? DEFAULT_REQUESTS_PER_MINUTE,
    getKeysInterceptor: options.getKeysInterceptor,
  });

  // jwks-rsa returns the same object for a cached key, so import each key once
  const imported = new WeakMap<SigningKey, Promise<CryptoKey>>();

  return async (kid) => {
    const signingKey = await client.getSigningKey(kid);
    let key = imported.get(signingKey);
    if (!key) {
      key = importPublicKey(signingKey.getPublicKey());
      imported.set(signingKey, key);
    }
    return key;
  };
}
