import { provideHttpClient } from "@angular/common/http";
import {
  HttpTestingController,
  provideHttpClientTesting,
} from "@angular/common/http/testing";
import { TestBed } from "@angular/core/testing";
import { StatementType } from "@app/models/trust-statement-verifier.model";
import { ED25519, ES256 } from "@app/services/crypto-service";
import { HolderKeyService } from "@app/services/holder-key.service";
import { TrustService } from "@app/services/trust-service";
import { base64url, compactDecrypt, compactVerify, decodeJwt, exportJWK, generateKeyPair, SignJWT } from "jose";
import { EMPTY, of } from "rxjs";
import { DcqlQueryDto, RequestObject } from "src/generated/verifier";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CredentialVerification } from "./credential-verification";

describe("Credential verification", () => {
  const requestUri = "https://verifier.example/request";
  const responseUri = "https://verifier.example/response";
  const verifierDid = "did:webvh:test:registry.example:verifier";
  const signingKid = `${verifierDid}#signing`;
  const clientId = `decentralized_identifier:${verifierDid}`;
  const scope = "example.identity";
  const query: DcqlQueryDto = {
    credentials: [
      { id: "identity", format: "dc+sd-jwt", meta: { vct_values: ["example-id"] } },
    ],
  };
  const idTS = statement(StatementType.IDENTITY_TRUST_STATEMENT, {
    sub: verifierDid,
  });
  const pvaTS = statement(
    StatementType.PROTECTED_VERIFICATION_AUTHORIZATION_TRUST_STATEMENT,
    { sub: verifierDid, authorized_fields: ["family_name"] },
  );
  const vqPS = statement(StatementType.VERIFICATION_QUERY_PUBLIC_STATEMENT, {
    sub: verifierDid,
    request: { type: "DCQL", scope, query },
  });
  const getVerificationTrustStatements = vi.fn();

  let http: HttpTestingController;
  let verification: CredentialVerification;

  beforeEach(() => {
    // Use the same Uint8Array constructor as TextEncoder in the jsdom environment.
    vi.stubGlobal("Uint8Array", new TextEncoder().encode("").constructor);
    getVerificationTrustStatements.mockReset().mockReturnValue(EMPTY);
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: TrustService, useValue: { getVerificationTrustStatements } },
      ],
    });

    http = TestBed.inject(HttpTestingController);
    verification = TestBed.runInInjectionContext(() => new CredentialVerification());
    verification.credentialInput.set(`${compactJwt("dc+sd-jwt", { vct: "example-id" })}~`);
  });

  afterEach(() => {
    http.verify();
    vi.unstubAllGlobals();
  });

  it("uses the scoped vqPS following an idTS and pvaTS to submit a presentation", async () => {
    const holder = TestBed.inject(HolderKeyService);
    await holder.initializeKeys();
    const encryptionKeys = await generateKeyPair("ECDH-ES");
    const encryptionJwk = await exportJWK(encryptionKeys.publicKey);
    getVerificationTrustStatements.mockReturnValue(
      of({ pvaTLS: null, vqPS: null, ncTLS: null }),
    );

    resolve({
      scope: `another.scope ${scope}`,
      verifier_info: [idTS, pvaTS, vqPS],
      response_mode: "direct_post.jwt",
      client_metadata: {
        jwks: { keys: [{ ...encryptionJwk, alg: "ECDH-ES" }] },
        encrypted_response_enc_values_supported: ["A256GCM"],
        vp_formats_supported: { "dc+sd-jwt": { "kb-jwt_alg_values": [ED25519] } },
      },
    });

    expect(verification.dcql()?.query).toEqual(query);
    expect(verification.trustStatements()?.vqPS).toBe(vqPS.data);
    expect(verification.idTSMatchesClientId()).toBe(true);
    expect(getVerificationTrustStatements).toHaveBeenCalledWith(verifierDid);
    http.expectOne("https://registry.example/verifier/did.jsonl").flush({
      state: { verificationMethod: [{ publicKeyJwk: holder.getJwk() }] },
    });

    const response = await vi.waitFor(() => {
      expect(verification.token()?.error).toBeUndefined();
      expect(verification.verification()?.error).toBeUndefined();
      return http.expectOne(responseUri);
    });
    expect(response.request.method).toBe("POST");
    const encryptedPayload = new URLSearchParams(response.request.body).get("response")!;
    const { plaintext } = await compactDecrypt(encryptedPayload, encryptionKeys.privateKey);
    const vpToken: Record<string, string[]> = JSON.parse(
      new TextDecoder().decode(plaintext),
    ).vp_token;
    expect(Object.keys(vpToken)).toEqual(["identity"]);
    expect(decodeJwt(vpToken["identity"][0].split("~").at(-1)!)).toMatchObject({
      aud: clientId,
      nonce: "test-nonce",
    });
    response.flush("OK");
    expect(verification.verification()?.submitted).toBe(true);
    expect(verification.presentationAlgorithmChecks().map(check => check.valid)).toEqual([undefined, false]);
    expect(verification.requestObject()?.signature?.error).toContain("Missing request object kid");
  });

  it.each([
    { alg: ES256, kid: signingKid, error: undefined },
    { alg: ED25519, kid: signingKid, error: undefined },
    { alg: ES256, kid: `${verifierDid}#other`, error: "Invalid request object signature" },
    { alg: ES256, kid: `${verifierDid}#missing`, error: "signing key not found" },
    { alg: ES256, kid: "did:example:other#signing", error: "does not match the verifier DID" },
  ])("checks the $alg signature for $kid and continues", async ({ alg, kid, error }) => {
    const response = await submitForSignedRequest(alg, kid);
    expect(response.request.method).toBe("POST");
    response.flush("OK");
    expect(verification.requestObject()?.signature?.valid).toBe(!error);
    expect(verification.presentationAlgorithmChecks().map(check => check.valid)).toEqual([undefined, undefined]);
    if (error) {
      expect(verification.requestObject()?.signature?.error).toContain(error);
    }
  });

  it.each([
    { sd: [ED25519], kb: [ES256], expected: [true, true] },
    { sd: [ES256, ED25519], kb: [ED25519, ES256], expected: [true, true] },
    { sd: [ES256], kb: [ES256], expected: [false, true] },
    { sd: [ED25519], kb: [ED25519], expected: [true, false] },
    { sd: [ES256], kb: [ED25519], expected: [false, false] },
    { sd: ["EdDSA"], kb: ["es256"], expected: [false, false] },
    { sd: undefined, kb: [ES256], expected: [undefined, true] },
    { sd: [ED25519], kb: undefined, expected: [true, undefined] },
    { sd: [], kb: ES256, expected: [false, false] },
    { sd: [ED25519, null], kb: null, expected: [false, false] },
  ])("checks the submitted SD-JWT against $sd and KB-JWT against $kb independently", async ({ sd, kb, expected }) => {
    const fixture = TestBed.createComponent(CredentialVerification);
    fixture.detectChanges();
    verification = fixture.componentInstance;
    const holder = TestBed.inject(HolderKeyService);
    await holder.initializeKeys();
    const issuer = await generateKeyPair(ED25519);
    const credential = await new SignJWT({ vct: "example-id", cnf: { jwk: holder.getJwk() } })
      .setProtectedHeader({ typ: "dc+sd-jwt", alg: ED25519 })
      .sign(issuer.privateKey);
    verification.credentialInput.set(`${credential}~`);

    const response = await submitForSignedRequest(ES256, signingKid, {
      "dc+sd-jwt": { "sd-jwt_alg_values": sd, "kb-jwt_alg_values": kb },
    });
    const vpToken = JSON.parse(new URLSearchParams(response.request.body).get("vp_token")!);
    const [sdJwt, kbJwt] = vpToken.identity[0].split("~");
    await compactVerify(sdJwt, issuer.publicKey);
    await compactVerify(kbJwt, holder.getJwk());
    response.flush("OK");
    expect(verification.verification()?.submitted).toBe(true);
    expect(verification.requestObject()?.signature?.valid).toBe(true);
    expect(verification.presentationAlgorithmChecks().map(check => check.valid)).toEqual(expected);

    fixture.detectChanges();
    const panel = fixture.nativeElement.querySelector('[panelTitle="Verifiable Presentation Token"]');
    const error = panel.querySelector(".error-message-panel")?.textContent ?? "";
    expect(panel.querySelectorAll(".icon--invalid")).toHaveLength(expected.filter(value => value === false).length);
    expect(panel.querySelectorAll(".icon--pending")).toHaveLength(expected.filter(value => value === undefined).length);
    expect(error.includes("sd-jwt_alg_values")).toBe(expected[0] === false);
    expect(error.includes("kb-jwt_alg_values")).toBe(expected[1] === false);
    verification.onClear();
    expect(verification.presentationAlgorithmChecks()).toEqual([]);
  });

  it("reads the Ed25519 KB-JWT header after the disclosures independently of the ES256 issuer", async () => {
    // Supply a prepared presentation because the wallet currently creates P-256 holder keys.
    const issuer = await generateKeyPair(ES256);
    const holder = await generateKeyPair(ED25519);
    const digest = async (value: string) => base64url.encode(new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)),
    ));
    const disclosure = base64url.encode(JSON.stringify(["salt", "family_name", "Example"]));
    const credential = await new SignJWT({
      vct: "example-id", cnf: { jwk: await exportJWK(holder.publicKey) }, _sd: [await digest(disclosure)],
    }).setProtectedHeader({ typ: "dc+sd-jwt", alg: ES256 }).sign(issuer.privateKey);
    const presentation = `${credential}~${disclosure}~`;
    verification.credentialInput.set(presentation);
    resolve({
      dcql_query: query,
      client_metadata: {
        vp_formats_supported: {
          "dc+sd-jwt": { "sd-jwt_alg_values": [ES256], "kb-jwt_alg_values": [ED25519] },
        },
      },
    });
    const kbJwt = await new SignJWT({ nonce: "test-nonce", sd_hash: await digest(presentation) })
      .setProtectedHeader({ typ: "kb+jwt", alg: ED25519 })
      .setAudience(clientId)
      .setIssuedAt()
      .sign(holder.privateKey);
    verification.token.set({ token: `${presentation}${kbJwt}` });
    expect(verification.presentationAlgorithmChecks().map(check => check.valid)).toEqual([true, true]);
  });

  async function submitForSignedRequest(alg: string, kid: string, formats?: object) {
    const holder = TestBed.inject(HolderKeyService);
    if (!holder.hasKeys()) await holder.initializeKeys();
    const signer = await generateKeyPair(alg);
    const jwt = await new SignJWT({
      client_id: clientId,
      nonce: "test-nonce",
      response_uri: responseUri,
      dcql_query: query,
      client_metadata: formats && { vp_formats_supported: formats },
    })
      .setProtectedHeader({ typ: "oauth-authz-req+jwt", alg, kid })
      .sign(signer.privateKey);
    const document = {
      id: verifierDid,
      verificationMethod: [
        { id: `${verifierDid}#other`, publicKeyJwk: holder.getJwk() },
        { id: signingKid, publicKeyJwk: await exportJWK(signer.publicKey) },
      ],
    };
    getVerificationTrustStatements.mockReturnValue(of({ pvaTLS: null, vqPS: null, ncTLS: null }));

    verification.onResolve(requestUri);
    http.expectOne(requestUri).flush(jwt);
    http.expectOne("https://registry.example/verifier/did.jsonl").flush(
      alg === ES256 ? { state: document } : [0, 0, 0, { value: document }],
    );

    return vi.waitFor(() => http.expectOne(responseUri));
  }

  it("leaves the signature unchecked for a JSON request object", () => {
    verification.onResolve(requestUri);
    http.expectOne(requestUri).flush({ client_id: clientId, dcql_query: query });
    expect(verification.dcql()?.query).toEqual(query);
    expect(verification.requestObject()?.signature).toBeUndefined();
  });

  it("shows a red signature error when the verifier DID cannot be resolved", () => {
    const fixture = TestBed.createComponent(CredentialVerification);
    fixture.detectChanges();
    verification = fixture.componentInstance;
    verification.credentialInput.set(`${compactJwt("dc+sd-jwt", {})}~`);
    getVerificationTrustStatements.mockReturnValue(of({ pvaTLS: null, vqPS: null, ncTLS: null }));
    resolve({ dcql_query: query });
    http.expectOne("https://registry.example/verifier/did.jsonl")
      .flush("", { status: 404, statusText: "Not Found" });
    fixture.detectChanges();

    const panel = fixture.nativeElement.querySelector('[panelTitle="Resolving Request Object"]');
    expect(panel.querySelector(".icon--invalid")?.parentElement.textContent).toContain("signature");
    expect(panel.querySelector(".error-message-panel")?.textContent).toContain("Could not resolve");
    verification.onClear();
    expect(verification.requestObject()?.signature).toBeUndefined();
  });

  it("keeps resolving requests with a direct dcql_query", () => {
    resolve({ dcql_query: query });

    expect(verification.dcql()?.query).toEqual(query);
    expect(verification.requiredCredentials()).toEqual(query.credentials);
  });

  it("reports an unmatched scope before attempting a presentation", () => {
    resolve({ scope: `${scope}.different`, verifier_info: [idTS, pvaTS, vqPS] });

    expect(verification.dcql()?.error).toMatchObject({
      message: "No vqPS in verifier_info matches the request scope",
    });
    expect(getVerificationTrustStatements).not.toHaveBeenCalled();
  });

  it("reports a matching vqPS without a DCQL query", () => {
    resolve({
      scope,
      verifier_info: [
        idTS,
        statement(StatementType.VERIFICATION_QUERY_PUBLIC_STATEMENT, {
          sub: verifierDid,
          request: { type: "DCQL", scope },
        }),
      ],
    });

    expect(verification.dcql()?.error).toMatchObject({
      message: "The matching vqPS does not contain a DCQL query",
    });
  });

  function resolve(request: RequestObject): void {
    verification.onResolve(requestUri);
    http.expectOne(requestUri).flush(
      compactJwt("oauth-authz-req+jwt", {
        client_id: clientId,
        iss: clientId,
        nonce: "test-nonce",
        response_uri: responseUri,
        ...request,
      }),
    );
  }

  function statement(typ: StatementType, payload: object) {
    return { format: "jwt", data: compactJwt(typ, payload) };
  }

  function compactJwt(typ: string, payload: object): string {
    const header = base64url.encode(JSON.stringify({ typ, alg: ES256 }));
    return `${header}.${base64url.encode(JSON.stringify(payload))}.test-signature`;
  }
});
