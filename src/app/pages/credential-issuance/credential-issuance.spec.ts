import { provideHttpClient } from '@angular/common/http';
import {
  HttpTestingController,
  provideHttpClientTesting,
} from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { ED25519, ES256 } from '@app/services/crypto-service';
import { DpopService } from '@app/services/dpop-service';
import { TrustService } from '@app/services/trust-service';
import { DpopKeyPair, VcKeyStoreService } from '@app/services/vc-key-store.service';
import { VcStoreService } from '@app/services/vc-store.service';
import { WalletService } from '@app/services/wallet-service';
import { decodeProtectedHeader, exportJWK, generateKeyPair, jwtVerify, SignJWT } from 'jose';
import { of } from 'rxjs';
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

  function startIssuance(
    numberOfProofs: number, proofAlgorithms: unknown, advertisedAlgorithms?: unknown,
    requestEncryption?: object,
  ) {
    localStorage.setItem('wallet_options', JSON.stringify({
      useSignedMetadata: false, useDPoP: false, payloadEncryptionPreference: false,
      numberOfProofs,
    }));
    vi.spyOn(TestBed.inject(TrustService), 'getIssuanceTrustStatements')
      .mockReturnValue(of({ ncTLS: null, piTLS: null }));
    const fixture = TestBed.createComponent(CredentialIssuance);
    fixture.componentInstance.onResolve(deeplink);
    httpTesting.expectOne(`${issuer}/.well-known/openid-credential-issuer`).flush({
      credential_issuer: issuer, credential_endpoint: credentialUrl, nonce_endpoint: nonceUrl,
      credential_request_encryption: requestEncryption,
      credential_configurations_supported: {
        other: {
          format: 'dc+sd-jwt',
          credential_signing_alg_values_supported: [ES256, ED25519],
          proof_types_supported: { jwt: { proof_signing_alg_values_supported: [ES256] } },
        },
        [configId]: {
          format: 'dc+sd-jwt',
          credential_signing_alg_values_supported: advertisedAlgorithms,
          proof_types_supported: { jwt: { proof_signing_alg_values_supported: proofAlgorithms } },
        },
      },
    });
    httpTesting.expectOne(`${issuer}/.well-known/openid-configuration`).flush({ token_endpoint: tokenUrl });
    httpTesting.expectOne(nonceUrl).flush({ c_nonce: 'initial-nonce' });
    httpTesting.expectOne(tokenUrl).flush({ access_token: 'access-token', token_type: 'Bearer' });
    httpTesting.expectOne(nonceUrl).flush({ c_nonce: 'proof-nonce' });
    return fixture;
  }

  async function issueBatch(credentials: string[], advertisedAlgorithms?: unknown) {
    const fixture = startIssuance(credentials.length, [ES256], advertisedAlgorithms);
    const request = await vi.waitFor(() => httpTesting.expectOne(credentialUrl));
    request.flush({ credentials: credentials.map(credential => ({ credential })) });
    return fixture;
  }

  it('signs every proof with the supported P-256 algorithm even when it is listed second', async () => {
    vi.stubGlobal('Uint8Array', new TextEncoder().encode('').constructor);
    const issuance = startIssuance(2, [ED25519, ES256], [ED25519]).componentInstance;
    const request = await vi.waitFor(() => httpTesting.expectOne(credentialUrl));
    const proofs = request.request.body.proofs.jwt;
    expect(proofs).toHaveLength(2);
    for (const proof of proofs) {
      const { jwk } = decodeProtectedHeader(proof);
      const { protectedHeader } = await jwtVerify(proof, jwk!, { algorithms: [ES256], audience: issuer });
      expect(protectedHeader.alg).toBe(ES256);
    }
    expect(issuance.proofAlgorithmChecks().map(check => check.valid)).toEqual([true, true]);
    issuance.onClear();
    expect(issuance.proofAlgorithmChecks()).toEqual([]);
  });

  it.each([
    { algorithms: [ED25519] },
    { algorithms: ['es256'] },
    { algorithms: undefined },
    { algorithms: [] },
    { algorithms: ES256 },
    { algorithms: [ES256, null] },
  ])('reports incompatible proof algorithms ($algorithms) before sending the request', async ({ algorithms }) => {
    const fixture = startIssuance(1, algorithms, [ES256]);
    const issuance = fixture.componentInstance;
    await vi.waitFor(() => expect(issuance.credentialError()).toBeDefined());
    expect(issuance.nonceError()).toBeUndefined();
    httpTesting.expectNone(credentialUrl);
    fixture.detectChanges();
    const panel = fixture.nativeElement.querySelector('[panelTitle="Resolving credential"]');
    expect(panel.querySelector('.error-message-panel')?.textContent).toContain('proof_signing_alg_values_supported');
    issuance.onClear();
  });

  it('does not take proof algorithms from a different configuration when the requested one is missing', async () => {
    const other = {
      format: 'dc+sd-jwt',
      proof_types_supported: { jwt: { proof_signing_alg_values_supported: [ES256] } },
    };
    await expect(TestBed.inject(WalletService).buildRequestCredential(
      { credential_issuer: issuer, credential_configurations_supported: { other } },
      { c_nonce: 'proof-nonce' }, configId,
    )).rejects.toThrow(`Missing credential configuration ${configId}`);
  });

  it('flags only the unadvertised proof in an encrypted request', async () => {
    vi.stubGlobal('Uint8Array', new TextEncoder().encode('').constructor);
    const signer = await generateKeyPair(ED25519);
    const publicJwk = await exportJWK(signer.publicKey);
    const sign = WalletService.prototype.buildHolderBindingWithKey;
    vi.spyOn(WalletService.prototype, 'buildHolderBindingWithKey')
      .mockImplementationOnce(sign)
      .mockImplementationOnce((now, audience, nonce) =>
        sign(now, audience, nonce, ED25519, signer.privateKey, publicJwk));
    const encryptionKey = await generateKeyPair('ECDH-ES');
    const fixture = startIssuance(2, [ES256], [ED25519], {
      encryption_required: true,
      jwks: { keys: [{ ...await exportJWK(encryptionKey.publicKey), alg: 'ECDH-ES' }] },
      enc_values_supported: ['A128GCM'], zip_values_supported: ['DEF'],
    });
    const request = await vi.waitFor(() => httpTesting.expectOne(credentialUrl));
    expect(request.request.body.split('.')).toHaveLength(5);
    fixture.detectChanges();
    const panel = fixture.nativeElement.querySelector('[panelTitle="Resolving credential"]');
    expect(panel.querySelectorAll('.icon--invalid')).toHaveLength(1);
    expect(panel.querySelector('.error-message-panel')?.textContent)
      .toBe(`Proof 2 — ${ED25519} is not in proof_signing_alg_values_supported [${ES256}]`);
    fixture.componentInstance.onClear();
  });

  it.each([
    { advertised: [ES256], expected: [true, false] },
    { advertised: [ED25519], expected: [false, true] },
    { advertised: [ED25519, ES256], expected: [true, true] },
    { advertised: ['es256'], expected: [false, false] },
    { advertised: undefined, expected: [undefined, undefined] },
    { advertised: [], expected: [false, false] },
    { advertised: ES256, expected: [false, false] },
    { advertised: [ES256, null], expected: [false, false] },
  ])('checks both valid VC signatures against the requested configuration ($advertised)', async ({ advertised, expected }) => {
    vi.stubGlobal('Uint8Array', new TextEncoder().encode('').constructor);
    const statusUrl = `${issuer}/status`;
    const credentials = await Promise.all([ES256, ED25519].map(async alg => {
      const signer = await generateKeyPair(alg);
      const kid = `${issuerDid}#${alg}`;
      const jwt = await new SignJWT({ iss: issuerDid, vct: configId, status: { status_list: { uri: statusUrl } } })
        .setProtectedHeader({ alg, kid }).sign(signer.privateKey);
      return { jwt, method: { id: kid, publicKeyJwk: await exportJWK(signer.publicKey) } };
    }));
    const fixture = await issueBatch(credentials.map(({ jwt }) => `${jwt}~`), advertised);
    const issuance = fixture.componentInstance;
    const registry = await vi.waitFor(() => httpTesting.expectOne(registryUrl));
    registry.flush({ state: { id: issuerDid, verificationMethod: credentials.map(({ method }) => method) } });
    await vi.waitFor(() => httpTesting.expectOne(statusUrl));
    await vi.waitFor(() => expect(issuance.credentialSignatures().map(s => s.valid)).toEqual([true, true]));
    expect(issuance.credentialAlgorithmChecks().map(check => check?.valid)).toEqual(expected);

    fixture.detectChanges();
    const panel = fixture.nativeElement.querySelector('[panelTitle="Resolving credential"]');
    const errorCount = expected.filter(value => value === false).length;
    expect(panel.querySelectorAll('.icon--invalid')).toHaveLength(errorCount);
    expect(panel.querySelectorAll('.icon--pending')).toHaveLength(advertised === undefined ? 2 : 0);
    if (errorCount === 1) {
      const index = expected.findIndex(value => value === false);
      const alg = [ES256, ED25519][index];
      expect(panel.querySelector('.error-message-panel')?.textContent)
        .toBe(`VC ${index + 1} — ${alg} is not in credential_signing_alg_values_supported [${advertised}]`);
    } else if (errorCount > 1) {
      expect(issuance.credentialSignatureError()).toContain('credential_signing_alg_values_supported');
    } else {
      expect(issuance.credentialSignatureError()).toBeUndefined();
    }
    issuance.onClear();
    expect(issuance.credentialAlgorithmChecks()).toEqual([]);
  });

  it.each([
    { second: 'valid', error: undefined },
    { second: 'wrong key', error: 'Invalid credential signature' },
    { second: 'unknown kid', error: 'Credential signing key not found' },
    { second: 'malformed', error: 'Invalid credential JWT header' },
  ])('checks each VC in order when the second credential is $second', async ({ second, error }) => {
    vi.stubGlobal('Uint8Array', new TextEncoder().encode('').constructor);
    const ec = await generateKeyPair(ES256);
    const ed = await generateKeyPair(ED25519);
    const edKid = `${issuerDid}#ed`;
    const statusUrl = `${issuer}/status`;
    const claims = { iss: issuerDid, vct: configId, status: { status_list: { uri: statusUrl } } };
    const signEc = (id: string) => new SignJWT(claims)
      .setProtectedHeader({ alg: ES256, kid: signingKid }).setJti(id).sign(ec.privateKey);
    const next = await new SignJWT(claims)
      .setProtectedHeader({ alg: ED25519, kid: second === 'unknown kid' ? `${issuerDid}#unknown` : edKid })
      .sign(second === 'wrong key' ? (await generateKeyPair(ED25519)).privateKey : ed.privateKey);
    const credentials = [
      `${await signEc('first')}~`,
      second === 'malformed' ? 'invalid~' : `${next}~`,
      `${await signEc('third')}~`,
    ];
    const fixture = await issueBatch(credentials);
    const issuance = fixture.componentInstance;
    const registry = await vi.waitFor(() => httpTesting.expectOne(registryUrl));
    registry.flush({
      state: {
        id: issuerDid,
        verificationMethod: [
          { id: signingKid, publicKeyJwk: await exportJWK(ec.publicKey) },
          { id: edKid, publicKeyJwk: await exportJWK(ed.publicKey) },
        ],
      },
    });
    await vi.waitFor(() => httpTesting.expectOne(statusUrl));
    expect(issuance.checkIfKeyPresent()).toBe(true);
    await vi.waitFor(() =>
      expect(issuance.credentialSignatures().map(result => result.valid)).toEqual([true, !error, true]));
    const store = TestBed.inject(VcStoreService);
    await vi.waitFor(() => expect(store.getAllVcs().map(vc => vc.credential)).toEqual(credentials));
    fixture.detectChanges();
    const panel = fixture.nativeElement.querySelector('[panelTitle="Resolving credential"]');
    expect(panel.querySelector('.error-message-panel')?.textContent).toBe(error && `VC 2 — ${error}`);
    issuance.onClear();
    expect(issuance.credentialSignatures()).toEqual([]);
  });

  it('checks the other VCs even if the first JWT is malformed and one DID is unavailable', async () => {
    vi.stubGlobal('Uint8Array', new TextEncoder().encode('').constructor);
    const signer = await generateKeyPair(ED25519);
    const sign = (kid: string) => new SignJWT({ vct: configId })
      .setProtectedHeader({ alg: ED25519, kid }).sign(signer.privateKey);
    const fixture = await issueBatch([
      'invalid~',
      `${await sign(signingKid)}~`,
      `${await sign('did:webvh:test:registry.example:other#key')}~`,
    ]);
    const registry = await vi.waitFor(() => httpTesting.expectOne(registryUrl));
    httpTesting.expectOne('https://registry.example/other/did.jsonl')
      .flush('', { status: 404, statusText: 'Not Found' });
    const publicKeyJwk = await exportJWK(signer.publicKey);
    registry.flush([0, 0, 0, { value: { id: issuerDid, verificationMethod: [{ id: signingKid, publicKeyJwk }] } }]);
    const issuance = fixture.componentInstance;
    await vi.waitFor(() => expect(issuance.credentialSignatures().map(s => s.valid)).toEqual([false, true, false]));
    expect(issuance.credentialSignatureError()).toContain('VC 1 — Invalid credential JWT header');
    expect(issuance.credentialSignatureError()).toContain('VC 3 — Could not resolve');
    issuance.onClear();
  });

  it('does not wait for another DID before checking the first VC and cancels pending checks on reset', async () => {
    vi.stubGlobal('Uint8Array', new TextEncoder().encode('').constructor);
    const signer = await generateKeyPair(ES256);
    const statusUrl = `${issuer}/status`;
    const sign = (kid: string) => new SignJWT({ iss: issuerDid, status: { status_list: { uri: statusUrl } } })
      .setProtectedHeader({ alg: ES256, kid }).sign(signer.privateKey);
    const fixture = await issueBatch([
      `${await sign(signingKid)}~`,
      `${await sign('did:webvh:test:registry.example:slow#key')}~`,
    ]);
    const registry = await vi.waitFor(() => httpTesting.expectOne(registryUrl));
    const pending = httpTesting.expectOne('https://registry.example/slow/did.jsonl');
    const publicKeyJwk = await exportJWK(signer.publicKey);
    registry.flush({ state: { id: issuerDid, verificationMethod: [{ id: signingKid, publicKeyJwk }] } });
    await vi.waitFor(() => httpTesting.expectOne(statusUrl));
    expect(fixture.componentInstance.credentialSignatures()[0].valid).toBe(true);
    fixture.componentInstance.onClear();
    expect(pending.cancelled).toBe(true);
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
