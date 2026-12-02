import { Injectable, Logger } from "@nestjs/common";
import KeySource from "./KeySource";
import LoadedPublicKey from "./LoadedPublicKey";

@Injectable()
export default class PublicKeyLoader {
  private static readonly MIN_MISS_RELOAD_INTERVAL_MS = 10_000;
  private readonly logger = new Logger(PublicKeyLoader.name);
  private inFlightReload: Promise<void> | null = null;
  private lastMissReloadFinishedAt = Number.NEGATIVE_INFINITY;
  private keySources: Map<KeySource, boolean> = new Map();
  private keysByKid: Map<string, LoadedPublicKey> = new Map();
  private keysByX5t: Map<string, LoadedPublicKey> = new Map();

  public async addKeySource(keySource: KeySource): Promise<void> {
    this.logger.verbose("Adding key source");
    this.keySources.set(keySource, false);
    await this.reloadKeys();
  }

  public reloadKeys(): Promise<void> {
    // Single-flight: concurrent callers share one in-flight reload
    if (this.inFlightReload === null) {
      this.inFlightReload = this.doReloadKeys().finally(() => {
        this.inFlightReload = null;
      });
    }
    return this.inFlightReload;
  }

  private async doReloadKeys(): Promise<void> {
    this.logger.verbose("Reloading keys");
    const keys: Promise<LoadedPublicKey[]>[] = [];

    for (const keySource of this.keySources.keys()) {
      this.keySources.set(keySource, true);
      keys.push(keySource.loadKeysFromSource());
    }

    const settled = await Promise.allSettled(keys);

    if (settled.length > 0 && settled.every((p) => p.status === "rejected")) {
      this.logger.warn(
        "All key sources failed, keeping previously loaded keys",
      );
      return;
    }

    const keyResults = settled
      .filter((p) => p.status === "fulfilled")
      .map((p) => p as PromiseFulfilledResult<LoadedPublicKey[]>)
      .flatMap((p) => p.value);

    // Build new maps and swap atomically, which also drops expired keys
    const newKeysByKid = new Map<string, LoadedPublicKey>();
    const newKeysByX5t = new Map<string, LoadedPublicKey>();

    for (const loadedKey of keyResults) {
      newKeysByKid.set(loadedKey.kid, loadedKey);
      newKeysByX5t.set(loadedKey.x5t, loadedKey);
    }
    this.keysByKid = newKeysByKid;
    this.keysByX5t = newKeysByX5t;
    this.logger.verbose(
      "Keys: " + Array.from(this.keysByKid.values()).map((key) => key.kid),
    );
    this.logger.verbose("Reloading keys done");
  }

  public async getLoadedPublicKey(
    kid: string,
    x5t?: string,
  ): Promise<LoadedPublicKey | null> {
    this.logger.verbose("Getting loaded public key");
    const existingKey = this._getLoadedPublicKey(kid, x5t);

    if (existingKey !== null) {
      return existingKey;
    }

    this.logger.verbose("Key not found, reloading keys");

    if (
      this.inFlightReload === null &&
      Date.now() - this.lastMissReloadFinishedAt <
        PublicKeyLoader.MIN_MISS_RELOAD_INTERVAL_MS
    ) {
      this.logger.verbose("Key reload on cache miss throttled");
      return null;
    }

    try {
      await this.reloadKeys();
    } finally {
      this.lastMissReloadFinishedAt = Date.now();
    }
    return this._getLoadedPublicKey(kid, x5t);
  }

  private _getLoadedPublicKey(
    kid: string,
    x5t?: string,
  ): LoadedPublicKey | null {
    this.logger.verbose("Getting loaded public key");
    this.logger.verbose("kid: " + kid);
    this.logger.verbose("x5t: " + x5t);
    if (kid) {
      const key = this.keysByKid.get(kid);

      if (key) {
        return key;
      }
    }

    if (x5t) {
      const key = this.keysByX5t.get(x5t);

      if (key) {
        return key;
      }
    }

    return null;
  }
}
