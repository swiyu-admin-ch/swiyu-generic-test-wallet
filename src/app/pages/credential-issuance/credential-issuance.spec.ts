import { provideHttpClient } from '@angular/common/http';
import {
  HttpTestingController,
  provideHttpClientTesting,
} from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { ED25519, ES256 } from '@app/services/crypto-service';
import { DpopService } from '@app/services/dpop-service';
import { DpopKeyPair, VcKeyStoreService } from '@app/services/vc-key-store.service';
import { WalletService } from '@app/services/wallet-service';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { CredentialIssuance } from './credential-issuance';

describe('Credential issuance', () => {
  const issuer = 'https://issuer.example';
  const issuerDid = 'did:webvh:test:registry.example:issuer';
  const signingKid = `${issuerDid}#signing`;
  const configurationKid = `${issuerDid}#configuration`;
  const registryUrl = 'https://registry.example/issuer/did.jsonl';
  const nonceUrl = `${issuer}/nonce`;
  const tokenUrl = `${issuer}/token`;
  const credentialUrl = `${issuer}/credential`;
  const configId = 'test-credential';
  const offer = {
    credential_issuer: issuer,
    credential_configuration_ids: [configId],
    grants: {
      'urn:ietf:params:oauth:grant-type:pre-authorized_code': {
        'pre-authorized_code': 'test-code',
      },
    },
  };
  const deeplink = `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(offer))}`;

  let httpTesting: HttpTestingController;

  beforeEach(() => {
    localStorage.removeItem('wallet_options');
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    httpTesting = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    httpTesting.verify();
    localStorage.removeItem('wallet_options');
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  async function resolveSignedMetadata(alg: string, kid?: string) {
    vi.stubGlobal('Uint8Array', new TextEncoder().encode('').constructor);
    const signer = await generateKeyPair(alg);
    const jwt = await new SignJWT({
      credential_issuer: issuer, sub: issuer, iss: 'https://other.example', nonce_endpoint: nonceUrl,
    })
      .setProtectedHeader({ typ: 'openidvci-issuer-metadata+jwt', alg, kid })
      .setIssuedAt()
      .sign(signer.privateKey);
    const fixture = TestBed.createComponent(CredentialIssuance);
    const issuance = fixture.componentInstance;
    issuance.onResolve(deeplink);
    const metadata = httpTesting.expectOne(`${issuer}/.well-known/openid-credential-issuer`);
    expect(metadata.request.headers.get('Accept')).toBe('application/jwt');
    metadata.flush(jwt);
    // Issuance must continue even while the signature check is pending.
    const configuration = httpTesting.expectOne(`${issuer}/.well-known/openid-configuration`);
    return { fixture, issuance, configuration, publicKeyJwk: await exportJWK(signer.publicKey) };
  }

  it.each([
    { alg: ES256, kid: signingKid, error: undefined },
    { alg: ED25519, kid: signingKid, error: undefined },
    { alg: ES256, kid: `${issuerDid}#other`, error: 'Invalid issuer metadata signature' },
    { alg: ES256, kid: `${issuerDid}#unknown`, error: 'Issuer metadata signing key not found' },
  ])('checks the $alg issuer metadata signature with $kid', async ({ alg, kid, error }) => {
    const { issuance, publicKeyJwk } = await resolveSignedMetadata(alg, kid);
    const otherKey = await generateKeyPair(alg);
    httpTesting.expectOne(registryUrl).flush({
      state: {
        id: issuerDid,
        verificationMethod: [
          { id: `${issuerDid}#other`, publicKeyJwk: await exportJWK(otherKey.publicKey) },
          { id: signingKid, publicKeyJwk },
        ],
      },
    });
    await vi.waitFor(() => expect(issuance.issuerMetadataSignature()?.valid).toBe(!error));
    expect(issuance.issuerMetadataSignature()?.error).toBe(error);
    issuance.onClear();
    expect(issuance.issuerMetadataSignature()).toBeUndefined();
  });

  it.each([
    { alg: ES256, kid: undefined, error: 'Missing or invalid issuer metadata kid' },
    { alg: ED25519, kid: `${signingKid}#extra`, error: 'Missing or invalid issuer metadata kid' },
    { alg: 'ES384', kid: signingKid, error: 'Unsupported issuer metadata signing algorithm' },
  ])('reports $alg with invalid header ($kid) without a registry lookup', async ({ alg, kid, error }) => {
    const { issuance } = await resolveSignedMetadata(alg, kid);
    expect(issuance.issuerMetadataSignature()?.error).toBe(error);
    issuance.onClear();
  });

  it('shows a red signature error if the registry returns a different DID', async () => {
    const { fixture, issuance, publicKeyJwk } = await resolveSignedMetadata(ES256, signingKid);
    httpTesting.expectOne(registryUrl).flush({
      state: { id: 'did:example:other', verificationMethod: [{ id: signingKid, publicKeyJwk }] },
    });
    await fixture.whenStable();
    fixture.detectChanges();
    const panel = fixture.nativeElement.querySelector('[panelTitle="Resolving issuer metadata"]');
    expect(panel.querySelector('.error-message-panel')?.textContent).toContain('does not match the resolved DID');
    issuance.onClear();
  });

  it('reports an unavailable metadata signing key without failing metadata decoding', async () => {
    const { issuance } = await resolveSignedMetadata(ED25519, signingKid);
    httpTesting.expectOne(registryUrl).flush('', { status: 404, statusText: 'Not Found' });
    expect(issuance.issuerMetadataSignature()?.error).toContain('Could not resolve');
    expect(issuance.issuerMetadataError()).toBeUndefined();
    issuance.onClear();
  });

  it.each([
    { alg: ES256, kid: configurationKid, error: undefined },
    { alg: ED25519, kid: configurationKid, error: undefined },
    { alg: ES256, kid: signingKid, error: 'Invalid OpenID configuration signature' },
    { alg: ED25519, kid: `${issuerDid}#unknown`, error: 'OpenID configuration signing key not found' },
  ])('checks the $alg OpenID configuration with its own $kid', async ({ alg, kid, error }) => {
    const { fixture, issuance, configuration, publicKeyJwk } = await resolveSignedMetadata(ES256, signingKid);
    const issuerRegistry = httpTesting.expectOne(registryUrl);
    const signer = await generateKeyPair(alg);
    const jwt = await new SignJWT({ issuer, token_endpoint: tokenUrl })
      .setProtectedHeader({ alg, kid })
      .sign(signer.privateKey);
    expect(configuration.request.headers.get('Accept')).toBe('application/jwt');
    configuration.flush(jwt);
    httpTesting.expectOne(nonceUrl);

    const state = {
      id: issuerDid,
      verificationMethod: [
        { id: signingKid, publicKeyJwk },
        { id: configurationKid, publicKeyJwk: await exportJWK(signer.publicKey) },
      ],
    };
    // Complete the two checks in reverse order to catch shared or overwritten results.
    httpTesting.expectOne(registryUrl).flush({ state });
    await vi.waitFor(() => expect(issuance.openIdConfigurationSignature()?.valid).toBe(!error));
    expect(issuance.issuerMetadataSignature()).toBeUndefined();
    issuerRegistry.flush({ state });
    await vi.waitFor(() => expect(issuance.issuerMetadataSignature()?.valid).toBe(true));
    expect(issuance.openIdConfigurationSignature()?.error).toBe(error);
    fixture.detectChanges();
    const panel = fixture.nativeElement.querySelector('[panelTitle="Resolving OpenID configuration"]');
    expect(panel.querySelector('.error-message-panel')?.textContent).toBe(error);
    issuance.onClear();
    expect(issuance.openIdConfigurationSignature()).toBeUndefined();
  });

  it('continues to check OpenID configuration when issuer metadata has no kid', async () => {
    const { issuance, configuration } = await resolveSignedMetadata(ES256);
    const signer = await generateKeyPair(ED25519);
    configuration.flush(await new SignJWT({ issuer, token_endpoint: tokenUrl })
      .setProtectedHeader({ alg: ED25519, kid: configurationKid })
      .sign(signer.privateKey));
    httpTesting.expectOne(nonceUrl);
    httpTesting.expectOne(registryUrl).flush({
      state: {
        id: issuerDid,
        verificationMethod: [{ id: configurationKid, publicKeyJwk: await exportJWK(signer.publicKey) }],
      },
    });
    await vi.waitFor(() => expect(issuance.openIdConfigurationSignature()?.valid).toBe(true));
    expect(issuance.issuerMetadataSignature()?.valid).toBe(false);
    issuance.onClear();
  });

  it.each([
    { useDPoP: undefined, expected: true },
    { useDPoP: false, expected: false },
  ])('honors the stored DPoP setting $useDPoP for the entire issuance', async ({ useDPoP, expected }) => {
    localStorage.setItem('wallet_options', JSON.stringify({ useSignedMetadata: false, useDPoP }));
    const wallet = TestBed.inject(WalletService);
    expect(wallet.getOptions().useDPoP).toBe(expected);

    const keys = {} as DpopKeyPair;
    const generateKeyPair = vi.spyOn(TestBed.inject(VcKeyStoreService), 'generateDpopKeyPair')
      .mockResolvedValue(keys);
    const createProof = vi.spyOn(TestBed.inject(DpopService), 'createProof')
      .mockResolvedValueOnce('token-proof')
      .mockResolvedValueOnce('credential-proof');
    vi.spyOn(wallet, 'buildRequestCredential').mockResolvedValue('encrypted-request');

    const issuance = TestBed.runInInjectionContext(() => new CredentialIssuance());
    issuance.onResolve(deeplink);
    httpTesting.expectOne(`${issuer}/.well-known/openid-credential-issuer`).flush({
      credential_issuer: issuer,
      credential_endpoint: credentialUrl,
      nonce_endpoint: nonceUrl,
    });
    expect(issuance.issuerMetadataSignature()).toBeUndefined();
    httpTesting.expectOne(`${issuer}/.well-known/openid-configuration`).flush({ token_endpoint: tokenUrl });
    expect(issuance.openIdConfigurationSignature()).toBeUndefined();
    httpTesting.expectOne(nonceUrl).flush({ c_nonce: 'initial-holder-nonce' });

    if (expected) {
      await respondWithDpopNonce('token-dpop-nonce');
    }
    const token = await vi.waitFor(() => httpTesting.expectOne(tokenUrl));
    expect(token.request.headers.get('DPoP')).toBe(expected ? 'token-proof' : null);

    wallet.updateUseDpop(!expected);
    token.flush({ access_token: 'access-token', token_type: expected ? 'DPoP' : 'Bearer' });
    httpTesting.expectOne(nonceUrl).flush({ c_nonce: 'credential-holder-nonce' });

    if (expected) {
      await respondWithDpopNonce('credential-dpop-nonce');
      expect(createProof).toHaveBeenNthCalledWith(1, keys, 'POST', tokenUrl, 'token-dpop-nonce');
      expect(createProof).toHaveBeenNthCalledWith(
        2, keys, 'POST', credentialUrl, 'credential-dpop-nonce', 'access-token',
      );
    }

    const credential = await vi.waitFor(() => httpTesting.expectOne(credentialUrl));
    expect(credential.request.headers.get('DPoP')).toBe(expected ? 'credential-proof' : null);
    expect(credential.request.headers.get('Authorization')).toBe(
      expected ? 'DPoP access-token' : 'Bearer access-token',
    );
    expect(generateKeyPair).toHaveBeenCalledTimes(expected ? 1 : 0);
    expect(createProof).toHaveBeenCalledTimes(expected ? 2 : 0);
    issuance.onClear();
  });

  async function respondWithDpopNonce(nonce: string): Promise<void> {
    const request = await vi.waitFor(() => httpTesting.expectOne(nonceUrl));
    request.flush({ c_nonce: 'holder-nonce' }, { headers: { 'DPoP-Nonce': nonce } });
  }
});
