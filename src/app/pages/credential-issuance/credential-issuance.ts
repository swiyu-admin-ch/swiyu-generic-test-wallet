import {
  Component,
  computed,
  DestroyRef,
  inject,
  signal,
  WritableSignal,
} from "@angular/core";
import { Credential } from "@app/components/credential-input/credential-input.component";
import { FormsModule } from "@angular/forms";
import { compactVerify, decodeJwt, decodeProtectedHeader } from "jose";
import {
  EMPTY, Observable, Subject, catchError, exhaustMap, from, map, merge, of, shareReplay,
  switchMap, take, takeUntil, tap, throwError,
} from "rxjs";
import { takeUntilDestroyed } from "@angular/core/rxjs-interop";
import { HttpErrorResponse } from "@angular/common/http";
import { MatButtonModule } from "@angular/material/button";
import { ValidationPanelComponent } from "@components/validation-panel/validation-panel.component";
import { ValidationItemComponent } from "@components/validation-item/validation-item.component";
import { MatList } from "@angular/material/list";
import { MatAccordion } from "@angular/material/expansion";
import { JsonPipe, KeyValuePipe } from "@angular/common";
import { MatFormFieldModule } from "@angular/material/form-field";
import { MatInputModule } from "@angular/material/input";
import { DeeplinkService } from "@services/deeplink.service";
import { DeeplinkInput } from "../../components/deeplink-input/deeplink-input.component";
import { MatCard, MatCardContent, MatCardTitle } from "@angular/material/card";
import { SdJwtStoreService } from "@services/sd-jwt-store.service";
import { environment } from "src/environments/environment";
import {
  CredentialConfiguration,
  CredentialEndpointResponse,
  IssuerCredentialRequestEncryption,
  IssuerCredentialResponseEncryption,
  NonceResponse,
  OAuthToken,
} from "src/generated/issuer";
import {
  JwtPayload,
  OpenIdMetadataResponse,
  RegistryEntry,
  OpenIdConfigResponse,
} from "@app/models/api-response";
import { DataViewerComponent } from "@app/components/data-viewer/data-viewer.component";
import { OIDVCIService } from "@app/services/oidvci-service";
import { CredentialOffer } from "@app/models/credential-offer";
import { CryptoService, ED25519, ES256, isSigningAlgorithmList } from "@app/services/crypto-service";
import { ErrorFormatterService } from "@app/services/error-formatter-service";
import { checkProofAlgorithm, WalletService } from "@app/services/wallet-service";
import { ApiService } from "@app/services/api-service";
import { RegistryService } from "@app/services/registryService";
import {
  DpopKeyPair,
  VcKeyStoreService,
} from "@app/services/vc-key-store.service";
import { VcStoreService } from "@app/services/vc-store.service";
import { TrustService } from "@app/services/trust-service";
import {
  TrustMarkers,
  TrustStatement,
} from "@app/models/trust-statement-verifier.model";
import { TrustStatementVerifierService } from "@app/services/trust-statement-verifier.service";
import { StatusService } from "@app/services/status-service";
import { DidResponse } from "@app/models/did-response";

interface SignatureResult {
  valid: boolean;
  error?: string;
  alg?: string;
}

type DidEntry = RegistryEntry[] | DidResponse;

@Component({
  selector: "app-credential-issuance",
  imports: [
    MatCard,
    MatCardTitle,
    MatCardContent,
    Credential,
    ValidationPanelComponent,
    ValidationItemComponent,
    JsonPipe,
    MatList,
    MatAccordion,
    FormsModule,
    MatInputModule,
    MatFormFieldModule,
    MatButtonModule,
    DeeplinkInput,
    DataViewerComponent,
    KeyValuePipe,
  ],
  templateUrl: "./credential-issuance.html",
  standalone: true,
})
export class CredentialIssuance {
  private destroyRef = inject(DestroyRef);
  private resetFlow = new Subject<void>();
  private transactionCodeSubmitted = new Subject<string>();
  private oidvciService = inject(OIDVCIService);
  private cryptoService = inject(CryptoService);
  private registryService = inject(RegistryService);
  private deeplinkService = inject(DeeplinkService);
  private walletService = inject(WalletService);
  private apiService = inject(ApiService);
  private statusService = inject(StatusService);
  private sdJwtStore = inject(SdJwtStoreService);
  private errorFormatter = inject(ErrorFormatterService);
  private vcKeyStore = inject(VcKeyStoreService);
  private vcStore = inject(VcStoreService);
  private trustService = inject(TrustService);
  private trustStatementVerifierService = inject(TrustStatementVerifierService);

  sdJwt = this.sdJwtStore.getIssuanceSdJwt();
  Array = Array;

  displayCorsRecommendation = signal(false);

  readonly panelOpenState = signal(false);
  public input =
    "swiyu://?credential_offer=%7B%22grants%22%3A%7B%22urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code%22%3A%7B%22pre-authorized_code%22%3A%225c2ce09c-44ac-45a1-9d25-d066dd8ad277%22%7D%7D%2C%22version%22%3A%221.0%22%2C%22credential_issuer%22%3A%22https%3A%2F%2Fbcs.admin.ch%2Fbcs-web%2Fissuer-agent%2Foid4vci%22%2C%22credential_configuration_ids%22%3A%5B%22betaid-sdjwt%22%5D%7D";

  credentialOffer: WritableSignal<CredentialOffer | undefined> =
    signal(undefined);
  transactionCodeMetadata = computed(() => this.credentialOffer()?.grants?.[
    "urn:ietf:params:oauth:grant-type:pre-authorized_code"
  ]?.tx_code);
  transactionCodeInputMode = computed(() => this.transactionCodeMetadata()?.input_mode ?? "numeric");
  awaitingTransactionCode = signal(false);
  transactionCode = "";
  credentialOfferError = signal<Record<string, any> | string | undefined>(
    undefined,
  );

  issuerMetadataResponse: WritableSignal<
    OpenIdMetadataResponse | string | undefined
  > = signal(undefined);
  issuerMetadata: WritableSignal<OpenIdMetadataResponse | undefined> =
    signal(undefined);
  issuerMetadataSignature = signal<SignatureResult | undefined>(undefined);
  issuerMetadataError = signal<Record<string, any> | string | undefined>(
    undefined,
  );
  decodedIdTS: WritableSignal<TrustStatement | undefined> = signal(undefined);
  trustMarkers: WritableSignal<TrustMarkers | undefined> = signal(undefined);
  trustMarkersError = signal<Record<string, any> | string | undefined>(
    undefined,
  );

  trustStatements: WritableSignal<
    | {
        idTS?: string;
        idTSDecoded?: TrustStatement;
        ncTLS?: string;
        ncTLSDecoded?: TrustStatement;
        piTLS?: string;
        piTLSDecoded?: TrustStatement;
        piaTS?: string;
        piaTSDecoded?: TrustStatement;
      }
    | undefined
  > = signal(undefined);

  vctAuthorization = computed(() => {
    const markers = this.trustMarkers();
    if (!markers) {
      return undefined;
    }
    if (!markers.governedUseCaseTrustMarker) {
      return { valid: true, text: "Vct is not protected" };
    }
    return markers.governedUseCaseAuthorizationTrustMarker
      ? { valid: true, text: "Issuer is authorized for protected vct" }
      : { valid: false, text: "Issuer is not authorized for protected vct" };
  });

  public issuerMetadataResponseJwtHeader = computed<JwtPayload | undefined>(
    () => {
      const issuerMetadataResponse = this.issuerMetadataResponse();
      if (
        !issuerMetadataResponse ||
        typeof issuerMetadataResponse !== "string"
      ) {
        return undefined;
      }

      const parts = issuerMetadataResponse.split(".");
      if (parts.length !== 3) {
        return undefined;
      }

      try {
        return JSON.parse(this.decodeBase64Url(parts[0]));
      } catch (error) {
        console.warn("Failed to decode issuer metadata JWT header", error);
        return undefined;
      }
    },
  );

  public issuerMetadataResponseJwtPayload = computed<JwtPayload | undefined>(
    () => {
      const issuerMetadataResponse = this.issuerMetadataResponse();
      if (
        !issuerMetadataResponse ||
        typeof issuerMetadataResponse !== "string"
      ) {
        return undefined;
      }

      const parts = issuerMetadataResponse.split(".");
      if (parts.length !== 3) {
        return undefined;
      }

      try {
        return JSON.parse(this.decodeBase64Url(parts[1]));
      } catch (error) {
        console.warn("Failed to decode issuer metadata JWT payload", error);
        return undefined;
      }
    },
  );

  public issuerMetadataKidMatchesSub = computed(() => {
    const header = this.issuerMetadataResponseJwtHeader();
    const kid = header?.["kid"];
    const sub = this.trustStatements()?.idTSDecoded?.sub;

    if (typeof kid !== "string" || !sub) {
      return false;
    }
    const iss = kid.split("#")[0]; // Extract the part before the '#' character

    return iss === sub;
  });

  credentialConfigurationsSupported: WritableSignal<
    Record<string, CredentialConfiguration> | undefined
  > = signal(undefined);
  readonly isSigningAlgorithmList = isSigningAlgorithmList;
  readonly supportsWalletProof = (algorithms: unknown) => checkProofAlgorithm(algorithms, ES256).valid;
  readonly proofAlgorithmChecks = signal<SignatureResult[]>([]);

  idTS: WritableSignal<Record<string, CredentialConfiguration> | undefined> =
    signal(undefined);

  openIdConfigurationResponse: WritableSignal<
    OpenIdConfigResponse | string | undefined
  > = signal(undefined);
  openIdConfiguration: WritableSignal<OpenIdConfigResponse | undefined> =
    signal(undefined);
  openIdConfigurationSignature = signal<SignatureResult | undefined>(undefined);
  openIdConfigurationError = signal<Record<string, any> | string | undefined>(
    undefined,
  );

  credentialResponse: WritableSignal<
    CredentialEndpointResponse | string | undefined
  > = signal(undefined);
  credential: WritableSignal<CredentialEndpointResponse | undefined> =
    signal(undefined);
  credentialSignatures = signal<SignatureResult[]>([]);
  credentialAlgorithmChecks = computed(() => {
    const configId = this.credentialOffer()?.credential_configuration_ids[0];
    const config = configId ? this.credentialConfigurationsSupported()?.[configId] : undefined;
    const advertised = config?.credential_signing_alg_values_supported;
    return this.credentialSignatures().map(({ alg }) => {
      if (!alg) return undefined;
      if (!config) {
        return { valid: false, error: `Missing credential configuration ${configId}` };
      }
      if (advertised === undefined) return undefined;
      if (!this.isSigningAlgorithmList(advertised)) {
        return { valid: false, error: "credential_signing_alg_values_supported must be a non-empty list of strings" };
      }
      return advertised.includes(alg)
        ? { valid: true }
        : { valid: false, error: `${alg} is not in credential_signing_alg_values_supported [${advertised.join(", ")}]` };
    });
  });
  credentialSignatureError = computed(() => [
    ...this.proofAlgorithmChecks().flatMap((check, index) =>
      check.error ? [`Proof ${index + 1} — ${check.error}`] : []),
    ...this.credentialSignatures().flatMap((result, index) => {
      const error = result.error ?? this.credentialAlgorithmChecks()[index]?.error;
      return error ? [`VC ${index + 1} — ${error}`] : [];
    }),
  ].join("\n") || undefined);
  credentialError = signal<Record<string, any> | string | undefined>(undefined);

  oAuthToken: WritableSignal<OAuthToken | undefined> = signal(undefined);
  oAuthTokenError = signal<Record<string, any> | string | undefined>(undefined);

  nonce: WritableSignal<NonceResponse | undefined> = signal(undefined);
  nonceError = signal<Record<string, any> | string | undefined>(undefined);

  registryEntry: WritableSignal<RegistryEntry | RegistryEntry[] | undefined> =
    signal(undefined);
  registryPublicKeys: WritableSignal<CryptoKey[] | undefined> =
    signal(undefined);
  registryEntryError = signal<Record<string, any> | string | undefined>(
    undefined,
  );

  decodedPayload: WritableSignal<JwtPayload | undefined> = signal(undefined);
  decodedHeader: WritableSignal<JwtPayload | undefined> = signal(undefined);
  decodedHeaderError = signal<Record<string, any> | string | undefined>(
    undefined,
  );

  credentialConfig: WritableSignal<Record<string, unknown> | undefined> =
    signal(undefined);
  openIdConfig: WritableSignal<Record<string, unknown> | undefined> =
    signal(undefined);
  tokenResponse: WritableSignal<OAuthToken | undefined> = signal(undefined);
  nonceResponse: WritableSignal<NonceResponse | undefined> = signal(undefined);
  credentialsResponse: WritableSignal<any | undefined> = signal(undefined);
  encodedCredential: WritableSignal<string | undefined> = signal(undefined);

  credentialRequestEncryption: WritableSignal<
    IssuerCredentialRequestEncryption | undefined
  > = signal(undefined);
  credentialResponseEncryption: WritableSignal<
    IssuerCredentialResponseEncryption | undefined
  > = signal(undefined);

  openidError = signal<Record<string, any> | string | undefined>(undefined);
  tokenError = signal<Record<string, any> | string | undefined>(undefined);

  public onClear(): void {
    this.reset();
  }

  public onResolve(input: string): void {
    this.reset();
    const { useDPoP } = this.walletService.getOptions();
    let dpopKeys: DpopKeyPair | undefined;

    from([input])
      .pipe(
        tap((deeplink: string) => {
          const credentialOffer: CredentialOffer =
            this.deeplinkService.decodeSwiyuDeeplink(deeplink);
          this.credentialOffer.set(credentialOffer);
          return of(null);
        }),
        catchError((error) => {
          this.credentialOfferError.set(this.errorFormatter.format(error));
          return EMPTY;
        }),
        switchMap(() => {
          const credentialIssuerUrl = this.credentialOffer()?.credential_issuer;
          if (!credentialIssuerUrl) {
            throw new Error("Missing credential_issuer");
          }
          const signed = this.walletService.getOptions().useSignedMetadata;

          return this.oidvciService.fetchIssuerMetadata(
            credentialIssuerUrl,
            signed,
          );
        }),
        tap((issuerMetadataResponse: OpenIdMetadataResponse | string) => {
          this.issuerMetadataResponse.set(issuerMetadataResponse);
          const issuerMetadata = typeof issuerMetadataResponse === "string"
            ? decodeJwt<OpenIdMetadataResponse>(issuerMetadataResponse)
            : issuerMetadataResponse;
          this.issuerMetadata.set(issuerMetadata);
          if (typeof issuerMetadataResponse === "string") {
            this.checkMetadataSignature(issuerMetadataResponse, "issuer metadata");
          }
          this.credentialConfigurationsSupported.set(
            issuerMetadata.credential_configurations_supported,
          );
          this.credentialRequestEncryption.set(
            issuerMetadata.credential_request_encryption,
          );
          this.credentialResponseEncryption.set(
            issuerMetadata.credential_response_encryption,
          );
        }),
        catchError((error) => {
          console.error(error);
          if (this.apiService.isLikelyCorsError(error)) {
            this.issuerMetadataError.set(
              this.errorFormatter.CORS_ERROR_MESSAGE,
            );
          } else {
            this.issuerMetadataError.set(this.errorFormatter.format(error));
          }
          return EMPTY;
        }),
        switchMap(() => {
          if (
            this.issuerMetadata().credential_issuer_identity_trust_statement
          ) {
            this.trustStatements.update((current) => ({
              ...current,
              idTS: this.issuerMetadata()!
                .credential_issuer_identity_trust_statement,
              idTSDecoded: this.cryptoService.decodeIfJwt<TrustStatement>(
                this.issuerMetadata()!
                  .credential_issuer_identity_trust_statement,
              ),
            }));
          }

          return of(
            this.issuerMetadata()
              .credential_issuer_identity_trust_statement as string,
          );
        }),
        catchError(() => {
          if (
            this.walletService.getOptions().useProtectedIssuance &&
            !this.issuerMetadata()?.credential_issuer_identity_trust_statement
          ) {
            return EMPTY;
          } else {
            return of(null);
          }
        }),
        switchMap(() => {
          const credentialIssuerUrl = this.issuerMetadata()?.credential_issuer;
          if (!credentialIssuerUrl) {
            throw new Error("Missing credential_issuer");
          }
          const signed = this.walletService.getOptions().useSignedMetadata;

          return this.oidvciService.fetchOpenIdConfiguration(
            credentialIssuerUrl,
            signed,
          );
        }),
        tap((openIdConfigurationResponse: OpenIdConfigResponse | string) => {
          this.openIdConfigurationResponse.set(openIdConfigurationResponse);
          if (typeof openIdConfigurationResponse === "string") {
            this.openIdConfiguration.set(decodeJwt<OpenIdConfigResponse>(openIdConfigurationResponse));
            this.checkMetadataSignature(openIdConfigurationResponse, "OpenID configuration");
          } else {
            this.openIdConfiguration.set(openIdConfigurationResponse);
          }
        }),
        catchError((error) => {
          this.openIdConfigurationError.set(this.errorFormatter.format(error));
          return EMPTY;
        }),
        switchMap(() => {
          const nonceEndpointUrl = this.issuerMetadata()
            ?.nonce_endpoint as string;

          if (!nonceEndpointUrl) {
            throw new Error("Missing nonceEndpointUrl");
          }

          return this.oidvciService.fetchNonce(nonceEndpointUrl);
        }),
        tap((nonce: NonceResponse) => this.nonce.set(nonce)),
        catchError((error) => {
          this.nonceError.set(this.errorFormatter.format(error));
          return EMPTY;
        }),
        switchMap(() =>
          useDPoP
            ? from(this.vcKeyStore.generateDpopKeyPair())
            : of(undefined),
        ),
        switchMap((keys: DpopKeyPair | undefined) => {
          dpopKeys = keys;
          const tokenEndpointUrl = this.openIdConfiguration()?.[
            "token_endpoint"
          ] as string;
          const preAuthCode = this.credentialOffer()?.grants?.[
            "urn:ietf:params:oauth:grant-type:pre-authorized_code"
          ]?.["pre-authorized_code"] as string;

          if (!tokenEndpointUrl) {
            throw new Error("Missing tokenEndpointUrl");
          }

          if (!preAuthCode) {
            throw new Error("Missing preAuthCode");
          }

          const nonceEndpointUrl = this.issuerMetadata()?.nonce_endpoint;
          if (!nonceEndpointUrl) {
            throw new Error("Missing nonceEndpointUrl");
          }

          const requiresCode = this.transactionCodeMetadata() !== undefined;
          this.awaitingTransactionCode.set(requiresCode);
          const code$: Observable<string | undefined> = requiresCode
            ? this.transactionCodeSubmitted
            : of(undefined);

          return code$.pipe(
            exhaustMap((code) => {
              this.awaitingTransactionCode.set(false);
              this.oAuthTokenError.set(undefined);
              return this.oidvciService.fetchAccessToken(
                tokenEndpointUrl,
                nonceEndpointUrl,
                preAuthCode,
                keys,
                code,
              ).pipe(
                catchError((error) => {
                  if (requiresCode && error instanceof HttpErrorResponse && error.error?.error === "invalid_tx_code") {
                    this.oAuthTokenError.set(this.errorFormatter.format(error));
                    this.awaitingTransactionCode.set(true);
                    return EMPTY;
                  }
                  return throwError(() => error);
                }),
              );
            }),
            take(1),
          );
        }),
        tap((oAuthToken: OAuthToken) => {
          this.oAuthToken.set(oAuthToken);
        }),
        catchError((error) => {
          console.error(error);
          this.oAuthTokenError.set(this.errorFormatter.format(error));
          return EMPTY;
        }),
        switchMap(() => {
          const nonceEndpointUrl = this.issuerMetadata()
            ?.nonce_endpoint as string;

          if (!nonceEndpointUrl) {
            throw new Error("Missing nonceEndpointUrl");
          }

          return this.oidvciService.fetchNonce(nonceEndpointUrl);
        }),
        catchError((error) => {
          console.error(error);
          this.nonceError.set(this.errorFormatter.format(error));
          return EMPTY;
        }),
        switchMap((nonce: NonceResponse) => {
          this.nonce.set(nonce);

          const issuerMetadata = this.issuerMetadata();
          if (!issuerMetadata) {
            throw new Error("Missing issuer metadata");
          }

          if (!nonce) {
            throw new Error("Missing nonce");
          }

          const numberOfProofs = this.walletService.getOptions().numberOfProofs;
          const proofsSizePreference =
            numberOfProofs === false ? null : numberOfProofs;

          return this.walletService.buildRequestCredential(
            issuerMetadata,
            nonce,
            this.credentialOffer()!.credential_configuration_ids[0],
            proofsSizePreference,
            this.walletService.getOptions().payloadEncryptionPreference,
          );
        }),
        tap(() => {
          const proofs = this.walletService.getGeneratedProofKeyPairs();
          this.proofAlgorithmChecks.set(proofs.map(proof => proof.algorithmCheck));
        }),
        catchError((error) => {
          console.error(error);
          this.credentialError.set(this.errorFormatter.format(error));
          return EMPTY;
        }),
        switchMap((payload: any) => {
          const credentialEndpointUrl =
            this.issuerMetadata()?.credential_endpoint;

          if (!credentialEndpointUrl) {
            throw new Error("Missing credentialEndpointUrl");
          }

          const accessToken = this.oAuthToken()?.["access_token"] as string;

          if (!accessToken) {
            throw new Error("Missing accessToken");
          }

          return this.oidvciService.fetchCredential(
            credentialEndpointUrl,
            this.issuerMetadata()?.nonce_endpoint!,
            payload,
            accessToken,
            dpopKeys,
          );
        }),
        switchMap((credentialResponse: CredentialEndpointResponse | string) => {
          this.credentialResponse.set(credentialResponse);

          return from(
            this.walletService.resolveResponseCredential(credentialResponse),
          );
        }),
        tap((credential: CredentialEndpointResponse) => {
          this.credential.set(credential);
          this.storeCredentialsWithKeys(credential);
        }),
        catchError((error) => {
          console.error(error);
          this.credentialError.set(this.errorFormatter.format(error));
          return EMPTY;
        }),
        switchMap((response: CredentialEndpointResponse) => this.checkCredentialSignatures(response)),
        tap((registryEntry) => {
          this.registryEntry.set(registryEntry);
        }),
        catchError((error) => {
          console.error(error);
          this.registryEntryError.set(this.errorFormatter.format(error));
          return EMPTY;
        }),
        switchMap((entry: RegistryEntry[] | DidResponse) =>
          this.registryService.getCryptoKeysFromRegistryEntry(entry),
        ),
        tap((cryptoKeys: CryptoKey[] | undefined) => {
          this.registryPublicKeys.set(cryptoKeys);
        }),
        switchMap(() => {
          return this.trustService.getIssuanceTrustStatements();
        }),
        tap((response) => {
          this.trustStatements.update((current) => ({
            ...current,
            ncTLS: response.ncTLS,
            ncTLSDecoded: this.cryptoService.decodeIfJwt<TrustStatement>(
              response.ncTLS,
            ),
            piTLS: response.piTLS,
            piTLSDecoded: this.cryptoService.decodeIfJwt<TrustStatement>(
              response.piTLS,
            ),
          }));
        }),
        switchMap(() => {
          const credential =
            this.credential()?.credentials?.[0]?.credential ?? null;
          if (!credential) {
            throw new Error("Credential is missing");
          }

          const jwt = credential.split("~")[0];

          if (Array.isArray(this.registryEntry())) {
            const registryEntry = this.registryEntry() as RegistryEntry[];
            return from(
              this.walletService.decodeJwtWithListRegistry(jwt, registryEntry),
            );
          } else {
            return from(
              this.walletService.decodeJwt(
                jwt,
                this.registryEntry() as RegistryEntry,
              ),
            );
          }
        }),
        tap((decodedPayload) => {
          this.decodedHeader.set(decodedPayload.protectedHeader as JwtPayload);
          this.decodedPayload.set(decodedPayload.payload as JwtPayload);
        }),
        switchMap((decoded) =>
          this.statusService.getStatusListByUrl(
            decoded.payload.status.status_list.uri as string,
          ),
        ),
        switchMap((statuslistEntry) => {
          const configId =
            this.credentialOffer()!.credential_configuration_ids[0];
          const credentialConfiguration =
            this.credentialConfigurationsSupported()?.[configId] as
              | Record<string, any>
              | undefined;
          const piaTS: string | undefined =
            credentialConfiguration?.[
              "protected_issuance_authorization_trust_statement"
            ];
          if (piaTS) {
            this.trustStatements.update((current) => ({
              ...current,
              piaTS,
              piaTSDecoded:
                this.cryptoService.decodeIfJwt<TrustStatement>(piaTS),
            }));
          }

          this.trustStatementVerifierService.initialize(
            [
              this.trustStatements()?.idTS,
              this.trustStatements()?.ncTLS,
              this.trustStatements()?.piTLS,
              piaTS,
            ].filter((statement): statement is string => !!statement),
            {
              allowedHosts: environment.allowedHosts,
            },
          );
          return this.trustStatementVerifierService.verifyIssuanceStatements(
            environment.trustRoot,
            (
              (this.issuerMetadata()?.iss ??
                this.decodedPayload()?.["iss"]) as string
            ).split("#")[0],
            this.decodedPayload()!["vct"] as string,
            this.registryPublicKeys() ?? [],
            statuslistEntry,
          );
        }),
        tap((verificationResult) => {
          this.trustMarkers.set(verificationResult.markers);
          this.trustMarkers()?.isTrustedIssuer();
        }),
        catchError((error) => {
          console.error(error);
          this.trustMarkersError.set(this.errorFormatter.format(error));
          return EMPTY;
        }),
        takeUntil(this.resetFlow),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(() => {
        const credential =
          this.credential()?.credentials?.[0]?.credential ?? null;
        if (credential) {
          this.encodedCredential.set(credential);
          const decodedPayloadData = this.decodedPayload() as Record<
            string,
            unknown
          >;
          const credentialType =
            (decodedPayloadData?.["vct"] as string) ||
            ((this.credentialConfig() as Record<string, unknown>)?.[
              "id"
            ] as string) ||
            "Credential";

          this.walletService.addVC(credentialType, credential);
        }
      });
  }

  private checkMetadataSignature(jwt: string, source: "issuer metadata" | "OpenID configuration"): void {
    const signature = source === "issuer metadata"
      ? this.issuerMetadataSignature
      : this.openIdConfigurationSignature;
    this.verifySignature(jwt, source).pipe(
      takeUntil(this.resetFlow),
      takeUntilDestroyed(this.destroyRef),
    ).subscribe((result) => signature.set(result));
  }

  private checkCredentialSignatures(response: CredentialEndpointResponse): Observable<DidEntry> {
    if (!response.credentials?.length) {
      throw new Error("Credential is missing");
    }
    const registries = new Map<string, Observable<DidEntry>>();
    const [first, ...others] = response.credentials.map((item, index) => {
      const jwt = typeof item?.credential === "string" ? item.credential.split("~", 1)[0] : "";
      return this.verifySignature(jwt, "credential", registries).pipe(
        tap(({ valid, error, alg }) => this.credentialSignatures.update((results) => {
          const updated = results.slice();
          updated[index] = { valid, error, alg };
          return updated;
        })),
      );
    });

    // The trust and status panels only need the first VC. Other checks run independently.
    merge(...others).pipe(
      takeUntil(this.resetFlow),
      takeUntilDestroyed(this.destroyRef),
    ).subscribe();
    return first.pipe(map(({ entry, error }) => {
      if (!entry) throw new Error(error);
      return entry;
    }));
  }

  private verifySignature(
    jwt: string,
    source: "issuer metadata" | "OpenID configuration" | "credential",
    registries = new Map<string, Observable<DidEntry>>(),
  ): Observable<SignatureResult & { entry?: DidEntry }> {
    let header;
    try {
      header = decodeProtectedHeader(jwt);
    } catch {
      return of({ valid: false, error: `Invalid ${source} JWT header` });
    }
    const { kid, alg } = header;
    const [did, fragment, extra] = typeof kid === "string" ? kid.split("#") : [];
    const [host, ...path] = (did ?? "").split(":").slice(3);
    if (!fragment || extra !== undefined || !/^did:(webvh|tdw):[^:]+:/.test(did)
      || !host || !/^[a-z0-9.-]+(%3A\d+)?$/i.test(host)) {
      return of({ valid: false, error: `Missing or invalid ${source} kid` });
    }
    if (alg !== ES256 && alg !== ED25519) {
      return of({ valid: false, error: `Unsupported ${source} signing algorithm` });
    }

    const title = source[0].toUpperCase() + source.slice(1);
    let registry = registries.get(did);
    if (!registry) {
      const url = `https://${host.replace(/%3A/i, ":")}/${path.join("/") || ".well-known"}/did.jsonl`;
      registry = this.oidvciService.fetchRegistryEntry(url).pipe(
        shareReplay({ bufferSize: 1, refCount: true }),
      );
      registries.set(did, registry);
    }
    return registry.pipe(
      switchMap(async (entry) => {
        const document = this.registryService.getDidDocument(entry);
        if (document.id !== did) {
          return { valid: false, error: `${title} kid does not match the resolved DID` };
        }
        const key = document.verificationMethod?.find((method) => method.id === kid)?.publicKeyJwk;
        if (!key) {
          return { entry, valid: false, error: `${title} signing key not found` };
        }
        try {
          const { protectedHeader } = await compactVerify(jwt, key);
          return { entry, valid: true, alg: protectedHeader.alg };
        } catch {
          return { entry, valid: false, error: `Invalid ${source} signature` };
        }
      }),
      catchError(() => of({ valid: false, error: `Could not resolve the ${source} signing key` })),
    );
  }

  public submitTransactionCode(): void {
    if (this.awaitingTransactionCode() && this.transactionCode.length > 0) {
      const code = this.transactionCode;
      this.transactionCode = "";
      this.transactionCodeSubmitted.next(code);
    }
  }

  public reset(): void {
    this.resetFlow.next();
    this.transactionCode = "";
    this.awaitingTransactionCode.set(false);
    this.credentialOffer.set(undefined);
    this.credentialOfferError.set(undefined);
    this.issuerMetadataResponse.set(undefined);
    this.issuerMetadata.set(undefined);
    this.issuerMetadataSignature.set(undefined);
    this.issuerMetadataError.set(undefined);
    this.credentialConfigurationsSupported.set(undefined);
    this.proofAlgorithmChecks.set([]);
    this.openIdConfigurationResponse.set(undefined);
    this.openIdConfiguration.set(undefined);
    this.openIdConfigurationSignature.set(undefined);
    this.openIdConfigurationError.set(undefined);
    this.credentialResponse.set(undefined);
    this.credential.set(undefined);
    this.credentialSignatures.set([]);
    this.credentialError.set(undefined);
    this.oAuthToken.set(undefined);
    this.oAuthTokenError.set(undefined);
    this.nonce.set(undefined);
    this.nonceError.set(undefined);
    this.registryEntry.set(undefined);
    this.registryEntryError.set(undefined);
    this.decodedPayload.set(undefined);
    this.decodedHeader.set(undefined);
    this.decodedHeaderError.set(undefined);
    this.credentialConfig.set(undefined);
    this.openIdConfig.set(undefined);
    this.tokenResponse.set(undefined);
    this.nonceResponse.set(undefined);
    this.credentialsResponse.set(undefined);
    this.encodedCredential.set(undefined);
    this.credentialRequestEncryption.set(undefined);
    this.credentialResponseEncryption.set(undefined);
    this.decodedIdTS.set(undefined);
    this.trustStatements.set(undefined);
    this.trustMarkers.set(undefined);
    this.trustMarkersError.set(undefined);
  }

  public checkIfKeyPresent = computed(() => {
    const entry = this.registryEntry() as DidEntry | undefined;
    const kid = this.decodedHeader()?.["kid"];
    if (!entry || !kid) return false;
    const document = this.registryService.getDidDocument(entry);
    return document.verificationMethod?.some((method) => method.id === kid) ?? false;
  });

  private decodeBase64Url(input: string): string {
    const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
    const decoded = atob(padded);
    return decodeURIComponent(
      decoded
        .split("")
        .map((c) => "%" + ("00" + c.charCodeAt(0).toString(16)).slice(-2))
        .join(""),
    );
  }

  private async storeCredentialsWithKeys(
    credential: CredentialEndpointResponse,
  ): Promise<void> {
    try {
      const credentials = credential.credentials ?? [];
      const proofKeyPairs = this.walletService.getGeneratedProofKeyPairs();
      const issuerId = this.issuerMetadata()?.["credential_issuer"] as string;
      const credentialType = this.credentialConfig()?.["id"] as string;

      for (let i = 0; i < credentials.length; i++) {
        const credentialJwt = credentials[i]?.credential as string;
        if (!credentialJwt) {
          continue;
        }

        const vcId = `vc_${issuerId}_${credentialType}_${Date.now()}_${i}`;

        const proofKeyPair = proofKeyPairs[i];
        if (proofKeyPair) {
          await this.vcKeyStore.generateKeyPairForVc(
            vcId,
            credentialType,
            issuerId,
            {
              privateKey: proofKeyPair.privateKey,
              jwk: proofKeyPair.jwk,
            },
          );
        } else {
          await this.vcKeyStore.generateKeyPairForVc(
            vcId,
            credentialType,
            issuerId,
          );
        }

        this.vcStore.storeVc(vcId, credentialJwt, credentialType, issuerId);
      }
    } catch (error) {
      console.error("Failed to store credentials with keys:", error);
    }
  }
}
