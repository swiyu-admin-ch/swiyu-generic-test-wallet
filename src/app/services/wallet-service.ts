import { inject, Injectable, signal, WritableSignal } from "@angular/core";
import { HolderKeyService } from "./holder-key.service";
import { CryptoService, ES256, isSigningAlgorithmList } from "./crypto-service";
import {
  JwtPayload,
  OpenIdMetadataResponse,
  RegistryEntry,
} from "@app/models/api-response";
import * as jose from "jose";
import {
  CreateCredentialRequest,
  CredentialConfiguration,
  CredentialEndpointResponse,
  NonceResponse,
} from "src/generated/issuer";
import { WalletOptions } from "@app/models/wallet-options";
import { VCRecord } from "@app/models/vc-record";
import { VcKeyStoreService } from "./vc-key-store.service";

interface ProofKeyPair {
  proofIndex: number;
  algorithmCheck: { alg?: string; valid: boolean; error?: string };
  privateKey: CryptoKey;
  jwk: jose.JWK;
}

export function checkProofAlgorithm(advertised: unknown, alg: string | undefined) {
  if (!isSigningAlgorithmList(advertised)) {
    return { alg, valid: false, error: "proof_signing_alg_values_supported must be a non-empty list of strings" };
  }
  if (!alg || !advertised.includes(alg)) {
    return { alg, valid: false, error: `${alg ?? "Missing alg"} is not in proof_signing_alg_values_supported [${advertised.join(", ")}]` };
  }
  return { alg, valid: true };
}

@Injectable({
  providedIn: "root",
})
export class WalletService {
  private holderKeyService = inject(HolderKeyService);
  private cryptoService = inject(CryptoService);
  private vcKeyStore = inject(VcKeyStoreService);
  private requestedVCs: WritableSignal<VCRecord[]> = signal([]);

  private readonly STORAGE_KEY = "wallet_options";
  private readonly defaultOptions: WalletOptions = {
    payloadEncryptionPreference: true,
    numberOfProofs: false,
    useSignedMetadata: true,
    useDPoP: true,
    useProtectedIssuance: false,
  };

  private walletOptions: WritableSignal<WalletOptions> = signal(
    this.loadOptions(),
  );

  constructor() {
    this.initializeOptions();
  }

  private loadOptions(): WalletOptions {
    try {
      const stored = localStorage.getItem(this.STORAGE_KEY);
      if (stored) {
        const options = JSON.parse(stored) as Partial<WalletOptions> | null;
        return {
          ...this.defaultOptions,
          ...options,
          useDPoP:
            typeof options?.useDPoP === "boolean"
              ? options.useDPoP
              : this.defaultOptions.useDPoP,
        };
      }
    } catch (error) {
      console.error("Failed to load wallet options from localStorage", error);
    }
    return this.defaultOptions;
  }

  private saveOptions(): void {
    try {
      localStorage.setItem(
        this.STORAGE_KEY,
        JSON.stringify(this.walletOptions()),
      );
    } catch (error) {
      console.error("Failed to save wallet options to localStorage", error);
    }
  }

  private initializeOptions(): void {
    this.walletOptions.set(this.loadOptions());
  }

  getOptions(): WalletOptions {
    return this.walletOptions();
  }

  getOptionsSignal(): WritableSignal<WalletOptions> {
    return this.walletOptions;
  }

  updatePayloadEncryptionPreference(value: boolean): void {
    this.walletOptions.update((options: WalletOptions) => ({
      ...options,
      payloadEncryptionPreference: value,
    }));
    this.saveOptions();
  }

  updateNumberOfProofs(value: false | number): void {
    this.walletOptions.update((options: WalletOptions) => ({
      ...options,
      numberOfProofs: value,
    }));
    this.saveOptions();
  }

  updateUseDpop(value: boolean): void {
    this.walletOptions.update((options: WalletOptions) => ({
      ...options,
      useDPoP: value,
    }));
    this.saveOptions();
  }

  updateUseSignedMetadata(value: boolean): void {
    this.walletOptions.update((options: WalletOptions) => ({
      ...options,
      useSignedMetadata: value,
    }));
    this.saveOptions();
  }

  updateUseProtectedIssuance(value: boolean): void {
    this.walletOptions.update((options: WalletOptions) => ({
      ...options,
      useProtectedIssuance: value,
    }));
    this.saveOptions();
  }

  resetToDefaults(): void {
    this.walletOptions.set(this.defaultOptions);
    this.saveOptions();
  }

  private ephemeralPrivateKey?: CryptoKey;
  private generatedProofKeyPairs: ProofKeyPair[] = [];

  setEphemeralPrivateKey(key: CryptoKey) {
    this.ephemeralPrivateKey = key;
  }

  getEphemeralPrivateKey(): CryptoKey | undefined {
    return this.ephemeralPrivateKey;
  }

  buildRegistryUrl(credential: string): string {
    if (!credential) {
      throw new Error("Missing credential in credential response");
    }
    const token = credential.split("~")[0];
    if (!token) {
      throw new Error("Missing token");
    }
    const decoded = jose.decodeJwt(token) as JwtPayload;
    const did = decoded["iss"] as string;
    if (!did) {
      throw new Error("Cannot find the iss");
    }
    const parts = did.split(":");
    return `https://${decodeURIComponent(did.substring(did.indexOf(parts[3]), did.length).replace(/:/g, "/"))}/did.jsonl`;
  }

  public async decodeJwt(
    jwt: string,
    registryEntry: Record<string, unknown>,
  ): Promise<{ payload: JwtPayload; protectedHeader: JwtPayload }> {
    const kid = (jose.decodeProtectedHeader(jwt) as JwtPayload)["kid"];
    const verificationMethods = (registryEntry[
      "state"
    ] as any);

    console.log("Decoding JWT with registry entry", { jwt, kid, verificationMethods });
    const verificationMethod = (
      (verificationMethods?.["verificationMethod"] as Record<
        string,
        unknown
      >[]) || []
    )
      .map((meth) =>
        (meth as Record<string, unknown>)["id"] === kid ? meth : null,
      )
      .filter(
        (
          meth: Record<string, unknown> | null,
        ): meth is Record<string, unknown> => meth != null,
      )[0];
    const jwk = verificationMethod?.["publicKeyJwk"] as CryptoKey;
    const { payload, protectedHeader } = await jose.jwtVerify(jwt, jwk, {});
    return {
      payload: payload as JwtPayload,
      protectedHeader: protectedHeader as JwtPayload,
    };
  }

  public async decodeJwtWithListRegistry(
    jwt: string,
    registryEntry: RegistryEntry[],
  ): Promise<{ payload: JwtPayload; protectedHeader: JwtPayload }> {
    const kid = (jose.decodeProtectedHeader(jwt) as JwtPayload)["kid"];
    const verificationMethods = (registryEntry[3] as Record<string, unknown>)?.[
      "value"
    ] as Record<string, unknown>;
    const verificationMethod = (
      (verificationMethods?.["verificationMethod"] as Record<
        string,
        unknown
      >[]) || []
    )
      .map((meth) =>
        (meth as Record<string, unknown>)["id"] === kid ? meth : null,
      )
      .filter(
        (
          meth: Record<string, unknown> | null,
        ): meth is Record<string, unknown> => meth != null,
      )[0];
    const jwk = verificationMethod?.["publicKeyJwk"] as CryptoKey;
    const { payload, protectedHeader } = await jose.jwtVerify(jwt, jwk, {});
    return {
      payload: payload as JwtPayload,
      protectedHeader: protectedHeader as JwtPayload,
    };
  }

  async buildRequestCredential(
    metadata: OpenIdMetadataResponse,
    nonce: NonceResponse,
    configId: string,
    proofsSizePreference: number | null = null,
    encryptionPreference = false,
  ): Promise<CreateCredentialRequest | string> {
    console.log("metadata", metadata);
    this.generatedProofKeyPairs = [];

    const buildEncrypted =
      metadata.credential_request_encryption?.encryption_required ||
      encryptionPreference;

    const numberOfProofs =
      proofsSizePreference ??
      metadata.batch_credential_issuance?.batch_size ??
      1;

    const credentialIssuer = metadata.credential_issuer as string;

    if (!credentialIssuer) {
      throw new Error("No credentialIssuer available");
    }

    const credentialConfiguration: CredentialConfiguration | undefined =
      metadata.credential_configurations_supported?.[configId];
    if (!credentialConfiguration) {
      throw new Error(`Missing credential configuration ${configId}`);
    }

    const format = credentialConfiguration.format;

    if (!format) {
      throw new Error("No format available");
    }

    const advertised = credentialConfiguration.proof_types_supported?.["jwt"]
      ?.proof_signing_alg_values_supported;
    // The wallet generates a P-256 holder key for each proof.
    const check = checkProofAlgorithm(advertised, ES256);
    if (!check.valid) {
      throw new Error(check.error);
    }

    const proofs = {
      proof_type: "jwt",
      jwt: [] as string[],
    };

    const keyPairs: ProofKeyPair[] = [];
    for (let i = 0; i < numberOfProofs; i++) {
      const { publicKey, privateKey } = await crypto.subtle.generateKey(
        {
          name: "ECDSA",
          namedCurve: "P-256",
        },
        true,
        ["sign", "verify"],
      );

      const jwk = await jose.exportJWK(publicKey);

      const jwt = await this.buildHolderBindingWithKey(
        Math.floor(Date.now() / 1000),
        credentialIssuer,
        nonce.c_nonce,
        ES256,
        privateKey,
        jwk,
      );
      keyPairs.push({
        proofIndex: i,
        algorithmCheck: checkProofAlgorithm(advertised, jose.decodeProtectedHeader(jwt).alg),
        privateKey,
        jwk,
      });
      proofs.jwt.push(jwt);
    }
    this.generatedProofKeyPairs = keyPairs;

    const payload: CreateCredentialRequest = {
      format,
      credential_configuration_id: configId,
      proofs,
    };

    const keyPair =
      await this.cryptoService.generateEphemeralKeyPair("ECDH-ES");
    this.setEphemeralPrivateKey(keyPair.privateKey);
    const publicJwk = await this.cryptoService.exportPublicJwk(
      keyPair.publicKey,
    );

    if (buildEncrypted) {
      const encConfig = metadata.credential_response_encryption;

      if (encConfig?.alg_values_supported?.length) {
        const alg = encConfig.alg_values_supported[0];
        const enc = encConfig.enc_values_supported?.[0];

        payload.credential_response_encryption = {
          alg,
          enc,
          jwk: publicJwk,
        };
      }

      const requestEnc = metadata.credential_request_encryption;
      const jwk = requestEnc?.jwks?.keys?.[0];
      const alg = jwk?.alg ? jwk?.alg : encConfig.alg_values_supported[0];
      const enc = requestEnc?.enc_values_supported?.[0];
      const zip = requestEnc?.zip_values_supported?.[0];

      if (!jwk) {
        throw new Error(
          "No encryption key available in credential_request_encryption.jwks.keys",
        );
      }
      if (!alg) {
        throw new Error(
          "No alg available in credential_request_encryption.jwks.keys",
        );
      }
      if (!enc) {
        throw new Error(
          "No encryption value available in credential_request_encryption.enc_values_supported",
        );
      }
      if (!zip) {
        throw new Error(
          "No encryption value available in credential_request_encryption.zip_values_supported",
        );
      }

      return this.cryptoService.encryptPayload(payload, jwk, alg, enc, zip);
    }

    return payload;
  }

  async buildHolderBinding(
    now: number,
    audience: string,
    nonce: string,
    alg: string,
  ): Promise<string> {
    const claims: Record<string, unknown> = {
      aud: audience,
      iat: now,
      nonce: nonce,
    };

    const jwt = await new jose.SignJWT(claims)
      .setProtectedHeader({
        alg: alg,
        typ: "openid4vci-proof+jwt",
        jwk: this.holderKeyService.getJwk(),
      })
      .setIssuedAt(now)
      .setAudience(audience)
      .setExpirationTime("2h")
      .sign(this.holderKeyService.getPrivateKey());

    return jwt;
  }

  async buildHolderBindingWithKey(
    now: number,
    audience: string,
    nonce: string,
    alg: string,
    privateKey: CryptoKey,
    jwk: jose.JWK,
  ): Promise<string> {
    const claims: Record<string, unknown> = {
      aud: audience,
      iat: now,
      nonce: nonce,
    };

    const jwt = await new jose.SignJWT(claims)
      .setProtectedHeader({ alg: alg, typ: "openid4vci-proof+jwt", jwk: jwk })
      .setIssuedAt(now)
      .setAudience(audience)
      .setExpirationTime("2h")
      .sign(privateKey);

    return jwt;
  }

  getGeneratedProofKeyPairs(): ProofKeyPair[] {
    return this.generatedProofKeyPairs;
  }

  async resolveResponseCredential(
    encryptedResponse: CredentialEndpointResponse | string,
  ) {
    const privateKey = this.getEphemeralPrivateKey();

    if (!privateKey) {
      throw new Error("Missing wallet ephemeral private key");
    }

    return this.cryptoService.decryptPayload(
      encryptedResponse,
      privateKey,
    ) as CredentialEndpointResponse;
  }

  getRequestedVCs(): WritableSignal<VCRecord[]> {
    return this.requestedVCs;
  }

  addVC(credentialType: string, sdJwt: string): void {
    const newVC: VCRecord = {
      id: `vc_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`,
      credentialType,
      issuedAt: new Date(),
      sdJwt,
    };

    this.requestedVCs.update((vcs) => [...vcs, newVC]);
  }

  removeVC(id: string): void {
    this.requestedVCs.update((vcs) => vcs.filter((vc) => vc.id !== id));
  }

  clearAll(): void {
    this.requestedVCs.set([]);
  }

  getVCCount(): number {
    return this.requestedVCs().length;
  }
}
