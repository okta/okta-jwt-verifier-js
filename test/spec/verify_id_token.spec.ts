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
import { Platform } from '../../src/index.ts';
import { JWT } from '@okta/auth-foundation';
import { nowSeconds, createToken, createVerifier, otherKey, ISSUER } from '../helpers.ts';

const CLIENT_ID = '0oaoesxtxmPf08QHk0h7';
const claims = { aud: CLIENT_ID, iss: ISSUER };
const rejects = async (p: Promise<unknown>, message: string | RegExp) => {
  await expect(p).rejects.toThrow(message instanceof RegExp ? message : new Error(message));
};

describe('Jwt Verifier - Verify ID Token', () => {
  describe('basic validation', () => {
    it('passes if the signature is valid and returns a JWT', async () => {
      const token = await createToken(claims);
      const jwt = await createVerifier().verifyIdToken(token, CLIENT_ID);
      expect(jwt).toBeInstanceOf(JWT);
      expect(jwt.claims.aud).toBe(CLIENT_ID);
    });

    it('fails if the signature is invalid', async () => {
      const token = await createToken(claims, {}, otherKey);
      await rejects(createVerifier().verifyIdToken(token, CLIENT_ID), 'Signature verification failed');
    });

    it('fails if iss claim does not match verifier issuer', async () => {
      const token = await createToken({ ...claims, iss: 'not-the-issuer' });
      await rejects(
        createVerifier().verifyIdToken(token, CLIENT_ID),
        `issuer not-the-issuer does not match expected issuer: ${ISSUER}`
      );
    });

    it('fails when no client id expectation is passed', async () => {
      // DefaultIDTokenValidator compares aud to the client id, so a missing one is an audience mismatch
      await rejects(createVerifier().verifyIdToken(await createToken(claims), undefined as any),
        'invalid audience (aud) claim');
    });

    it('fails with an audience that does not match the client id', async () => {
      const token = await createToken({ ...claims, aud: 'wrong_client_id' });
      await rejects(createVerifier().verifyIdToken(token, CLIENT_ID), 'invalid audience (aud) claim');
    });

    it('fails with a placeholder client id', async () => {
      await rejects(createVerifier().verifyIdToken(await createToken(claims), '{clientId}'), 'invalid audience (aud) claim');
    });

    it('fails if the token is expired', async () => {
      const now = nowSeconds();
      const token = await createToken({ ...claims, iat: now - 3600, exp: now - 10 });
      await rejects(createVerifier().verifyIdToken(token, CLIENT_ID), 'Jwt is expired');
    });

    it('fails if iat is outside the grace interval', async () => {
      const now = nowSeconds();
      const token = await createToken({ ...claims, iat: now - 1800, exp: now + 1800 });
      await rejects(createVerifier().verifyIdToken(token, CLIENT_ID), /issuedAtTime/);
    });

    it('allows a non-https issuer when the https check is disabled', async () => {
      jest.spyOn(console, 'warn').mockImplementation(() => {});
      const issuer = 'http://foo.okta.com/oauth2/default';
      const token = await createToken({ ...claims, iss: issuer });
      const verifier = createVerifier({ issuer, testing: { disableHttpsCheck: true } });
      await verifier.verifyIdToken(token, CLIENT_ID);
    });
  });

  describe('nonce', () => {
    // BEHAVIOR CHANGE from v4, which threw 'expected nonce is required'. DefaultIDTokenValidator only checks the
    // nonce when the caller passes one, so callers that started an auth request with a nonce must pass it.
    it('does not check the nonce when none is expected', async () => {
      const token = await createToken({ ...claims, nonce: 'foo' });
      await createVerifier().verifyIdToken(token, CLIENT_ID);
    });

    it('fails when a nonce is expected but the claim is missing', async () => {
      await rejects(
        createVerifier().verifyIdToken(await createToken(claims), CLIENT_ID, 'some'),
        'nonce mismatch'
      );
    });

    it('passes when the nonce matches', async () => {
      await createVerifier().verifyIdToken(await createToken({ ...claims, nonce: 'foo' }), CLIENT_ID, 'foo');
    });

    it('fails when the nonce does not match', async () => {
      await rejects(
        createVerifier().verifyIdToken(await createToken({ ...claims, nonce: 'foo' }), CLIENT_ID, 'bar'),
        'nonce mismatch'
      );
    });
  });

  describe('assertClaims', () => {
    it('applies asserted claims', async () => {
      const verifier = createVerifier({ assertClaims: { 'groups.includes': 'Everyone' } });
      const token = await createToken({ ...claims, groups: ['Everyone'] });
      const jwt = await verifier.verifyIdToken(token, CLIENT_ID);
      expect(jwt.claims.groups).toEqual(['Everyone']);
    });

    it('fails when an asserted claim is missing', async () => {
      const verifier = createVerifier({ assertClaims: { 'groups.includes': 'Yet Another' } });
      const token = await createToken({ ...claims, groups: ['Everyone'] });
      await rejects(verifier.verifyIdToken(token, CLIENT_ID), /does not include expected value 'Yet Another'/);
    });
  });

  describe('verified JWT', () => {
    it('exposes claims, header and raw token through getters', async () => {
      const token = await createToken(claims);
      const jwt = await createVerifier().verifyIdToken(token, CLIENT_ID);
      expect(jwt.rawValue).toBe(token);
      expect(jwt.toString()).toBe(token);
      expect(jwt.header.alg).toBe('RS256');
      expect(jwt.issuer).toBe(ISSUER);
    });

    // regression: the \`JWT.isExpired\` getter was inverted in @okta/auth-foundation < 0.11.0
    it('reports isExpired === false for a valid token', async () => {
      const jwt = await createVerifier().verifyIdToken(await createToken(claims), CLIENT_ID);
      expect(jwt.isExpired).toBe(false);
    });

    describe('with Platform.TimeCoordinator.clockTolerance', () => {
      let tolerance: number;
      beforeEach(() => { tolerance = Platform.TimeCoordinator.clockTolerance; });
      afterEach(() => { Platform.TimeCoordinator.clockTolerance = tolerance; });

      it('accepts a token with plenty of time left', async () => {
        Platform.TimeCoordinator.clockTolerance = 30;
        const token = await createToken({ ...claims, exp: nowSeconds() + 100 });
        await createVerifier().verifyIdToken(token, CLIENT_ID);
      });

      // KNOWN ISSUE in @okta/auth-foundation 0.11.0: `JWT.isExpired` and `DefaultIDTokenValidator`'s `expirationTime`
      // check use `isBefore(exp)`, for which a larger tolerance is stricter. A tolerance of N therefore rejects a token
      // N seconds BEFORE it expires, instead of accepting it N seconds after. The access token path is not affected.
      // Remove `.failing` once fixed.
      it.failing('accepts a token in the last seconds before it expires', async () => {
        Platform.TimeCoordinator.clockTolerance = 30;
        const token = await createToken({ ...claims, exp: nowSeconds() + 10 });
        await createVerifier().verifyIdToken(token, CLIENT_ID);
      });
    });

    it('has no setters for claims', async () => {
      const jwt = await createVerifier().verifyIdToken(await createToken(claims), CLIENT_ID);
      expect(() => { (jwt as any).claims = {}; }).toThrow();
      expect(() => { (jwt as any).header = {}; }).toThrow();
    });
  });
});
