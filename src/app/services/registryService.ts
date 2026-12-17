import { Injectable, inject } from "@angular/core";
import { RegistryEntry } from "@app/models/api-response";
import { DidResponse, VerificationMethod } from "@app/models/did-response";
import {
  EMPTY,
  from,
  of,
  switchMap,
  catchError,
  map,
  tap,
  Observable,
} from "rxjs";
import { CryptoService } from "@app/services/crypto-service";

@Injectable({
  providedIn: "root",
})
export class RegistryService {
  private cryptoService = inject(CryptoService);

  getDidDocument(entry: RegistryEntry[] | DidResponse): DidResponse["state"] {
    return Array.isArray(entry)
      ? (entry[3] as { value: DidResponse["state"] }).value
      : entry.state;
  }

  public getCryptoKeysFromRegistryEntry(
    entry: RegistryEntry[] | DidResponse,
  ): Observable<Promise<CryptoKey>> {
    const verificationMethods = this.getDidDocument(entry).verificationMethod ?? [];

    return from(
      verificationMethods.map(
        (vm: VerificationMethod) =>
          this.cryptoService.getCryptoKeyFromJwk(
            vm.publicKeyJwk,
          ) as Promise<CryptoKey>,
      ),
    );
  }
}
