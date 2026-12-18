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

import { jest } from '@jest/globals';
import OktaJwtVerifier from '../../src/index.ts';
import { createToken, generateKey, jwksResponse, defaultKey, ISSUER } from '../helpers.ts';

const claims = { aud: 'api://default', iss: ISSUER };
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

describe('JWKS loading (jwks-rsa)', () => {
  const setup = (options: Record<string, unknown> = {}, respond: () => Response = () => jwksResponse(defaultKey)) => {
    const fetchImpl = jest.fn<typeof fetch>(async () => respond());
    const verifier = new OktaJwtVerifier({ issuer: ISSUER, fetchImpl, ...options });
    return { fetchImpl, verifier };
  };
  const verify = async (verifier: OktaJwtVerifier, header: Record<string, unknown> = {}, key = defaultKey) =>
    verifier.verifyAccessToken(await createToken(claims, header, key), claims.aud);

  it('fetches keys from the issuer jwks uri', async () => {
    const { fetchImpl, verifier } = setup();
    await verify(verifier);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(fetchImpl.mock.calls[0][0]).toBe(`${ISSUER}/v1/keys`);
  });

  it('uses a custom jwksUri', async () => {
    const { fetchImpl, verifier } = setup({ jwksUri: 'https://keys.example.com/jwks' });
    await verify(verifier);
    expect(fetchImpl.mock.calls[0][0]).toBe('https://keys.example.com/jwks');
  });

  it('caches keys between verifications', async () => {
    const { fetchImpl, verifier } = setup();
    await verify(verifier);
    await verify(verifier);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it('picks up a rotated key (new kid) without waiting for the cache to expire', async () => {
    const rotated = await generateKey('rotated-kid');
    let current = defaultKey;
    const fetchImpl = jest.fn<typeof fetch>(async () => jwksResponse(current));
    const verifier = new OktaJwtVerifier({ issuer: ISSUER, fetchImpl });
    await verify(verifier);
    current = rotated;
    await verify(verifier, { kid: 'rotated-kid' }, rotated);
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });

  it('re-fetches once the cache expires (jwksCacheOptions.maxAge)', async () => {
    const { fetchImpl, verifier } = setup({ jwksCacheOptions: { maxAge: 50 } });
    await verify(verifier);
    await verify(verifier);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    await sleep(80);
    await verify(verifier);
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });

  it('fails for a kid that is not in the key set', async () => {
    const { verifier } = setup();
    await expect(verify(verifier, { kid: 'nope' })).rejects.toThrow("Unable to find a signing key that matches 'nope'");
  });

  describe('rate limiting (jwksCacheOptions.requestsPerMinute)', () => {
    it('limits requests caused by unknown kids', async () => {
      const { fetchImpl, verifier } = setup({ jwksCacheOptions: { requestsPerMinute: 3 } });
      for (let i = 0; i < 3; i++) {
        await expect(verify(verifier, { kid: `unknown-${i}` })).rejects.toThrow(/Unable to find a signing key/);
      }
      await expect(verify(verifier, { kid: 'unknown-3' })).rejects.toMatchObject({ name: 'JwksRateLimitError' });
      expect(fetchImpl).toHaveBeenCalledTimes(3);
    });

    it('defaults to 10 requests per minute', async () => {
      const { fetchImpl, verifier } = setup();
      for (let i = 0; i < 12; i++) {
        await verify(verifier, { kid: `unknown-${i}` }).catch(() => {});
      }
      expect(fetchImpl).toHaveBeenCalledTimes(10);
    });

    it('does not limit verification of cached keys', async () => {
      const { verifier } = setup({ jwksCacheOptions: { requestsPerMinute: 1 } });
      for (let i = 0; i < 5; i++) {
        await verify(verifier);
      }
    });
  });

  describe('stale keys (jwksCacheOptions.maxAgeFallback)', () => {
    const flaky = () => {
      let down = false;
      const onStaleFallback = jest.fn();
      const fetchImpl = jest.fn<typeof fetch>(async () => (down ? new Response('down', { status: 503 }) : jwksResponse(defaultKey)));
      const verifier = new OktaJwtVerifier({
        issuer: ISSUER, fetchImpl, jwksCacheOptions: { maxAge: 30, maxAgeFallback: 60_000, onStaleFallback }
      });
      return { fetchImpl, verifier, onStaleFallback, setDown: (value: boolean) => { down = value; } };
    };

    it('serves the stale key when the endpoint is down, and reports it', async () => {
      const { verifier, onStaleFallback, setDown } = flaky();
      await verify(verifier);
      setDown(true);
      await sleep(60);
      await verify(verifier);
      expect(onStaleFallback).toHaveBeenCalledTimes(1);
      expect(onStaleFallback.mock.calls[0][0]).toBeInstanceOf(Error);
      expect(onStaleFallback.mock.calls[0][1]).toBe('test-kid');
    });

    it('is off by default: an expired key is not served while the endpoint is down', async () => {
      let down = false;
      const fetchImpl = jest.fn<typeof fetch>(async () => (down ? new Response('x', { status: 503 }) : jwksResponse(defaultKey)));
      const verifier = new OktaJwtVerifier({ issuer: ISSUER, fetchImpl, jwksCacheOptions: { maxAge: 30 } });
      await verify(verifier);
      down = true;
      await sleep(60);
      await expect(verify(verifier)).rejects.toThrow(/HTTP 503/);
    });
  });

  describe('getKeysInterceptor', () => {
    it('is used instead of fetching when it has the kid', async () => {
      const fetchImpl = jest.fn<typeof fetch>();
      const verifier = new OktaJwtVerifier({ issuer: ISSUER, fetchImpl, getKeysInterceptor: async () => [defaultKey.jwk as any] });
      await verify(verifier);
      expect(fetchImpl).not.toHaveBeenCalled();
    });

    it('falls back to fetching when it returns no keys', async () => {
      const { fetchImpl, verifier } = setup({ getKeysInterceptor: async () => [] });
      await verify(verifier);
      expect(fetchImpl).toHaveBeenCalledTimes(1);
    });

    it('falls back to fetching when it has keys but none match the kid', async () => {
      const other = await generateKey('other-kid');
      const { fetchImpl, verifier } = setup({ getKeysInterceptor: async () => [other.jwk] });
      await verify(verifier);
      expect(fetchImpl).toHaveBeenCalledTimes(1);
    });

    it('propagates an error thrown by the interceptor without fetching', async () => {
      const { fetchImpl, verifier } = setup({ getKeysInterceptor: async () => { throw new Error('file missing'); } });
      await expect(verify(verifier)).rejects.toThrow('file missing');
      expect(fetchImpl).not.toHaveBeenCalled();
    });
  });

  it('passes the dispatcher through to fetch', async () => {
    const dispatcher: any = {};
    const { fetchImpl, verifier } = setup({ dispatcher });
    await verify(verifier);
    expect((fetchImpl.mock.calls[0][1] as any).dispatcher).toBe(dispatcher);
  });

  it('rejects a non-ok response', async () => {
    const { verifier } = setup({}, () => new Response('nope', { status: 500 }));
    await expect(verify(verifier)).rejects.toThrow(/Unable to fetch JWKS .* HTTP 500/);
  });

  it('rejects a malformed jwks document', async () => {
    const { verifier } = setup({}, () => new Response(JSON.stringify({ nope: true })));
    await expect(verify(verifier)).rejects.toThrow();
  });
});
