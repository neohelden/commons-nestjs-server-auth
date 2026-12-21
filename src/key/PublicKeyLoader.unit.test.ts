import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  jest,
} from "@jest/globals";
import { KeyObject, generateKeyPairSync } from "crypto";
import KeySource from "./KeySource";
import LoadedPublicKey from "./LoadedPublicKey";
import PublicKeyLoader from "./PublicKeyLoader";

describe("publicKeyLoader", () => {
  let publicKeyLoader: PublicKeyLoader;
  let keyPair: { publicKey: KeyObject; privateKey: KeyObject };

  beforeEach(() => {
    publicKeyLoader = new PublicKeyLoader();
    keyPair = generateKeyPairSync("rsa", {
      modulusLength: 2048,
    });
  });

  describe("addKeySource", () => {
    it("should add a key source", async () => {
      const key = new LoadedPublicKey(
        "test",
        "test",
        keyPair.publicKey,
        null as unknown as KeySource,
        "https://example.com",
        "RSA",
      );

      await publicKeyLoader.addKeySource({
        loadKeysFromSource: () => Promise.resolve([key]),
      } as KeySource);

      await expect(
        publicKeyLoader.getLoadedPublicKey("test", "test"),
      ).resolves.toStrictEqual(key);
    });
  });

  describe("reloadKeys", () => {
    it("should not throw if a keysource is not available", async () => {
      await publicKeyLoader.addKeySource({
        loadKeysFromSource: () => Promise.reject(new Error("test")),
      } as KeySource);

      await expect(publicKeyLoader.reloadKeys()).resolves.toBeUndefined();
    });
  });

  describe("getLoadedPublicKey", () => {
    it("should return null if no key is found", async () => {
      await expect(
        publicKeyLoader.getLoadedPublicKey("test", "test"),
      ).resolves.toBeNull();
    });

    it("should return a key if it is found", async () => {
      const key = new LoadedPublicKey(
        "test",
        "test",
        keyPair.publicKey,
        null as unknown as KeySource,
        "https://example.com",
        "RSA",
      );

      await publicKeyLoader.addKeySource({
        loadKeysFromSource: () => Promise.resolve([key]),
      } as KeySource);

      await expect(
        publicKeyLoader.getLoadedPublicKey("test", "test"),
      ).resolves.toStrictEqual(key);
    });

    it("should reload sources if the key is not found", async () => {
      const key = new LoadedPublicKey(
        "test",
        "test",
        keyPair.publicKey,
        null as unknown as KeySource,
        "https://example.com",
        "RSA",
      );

      const loadKeysFromSource = jest
        .fn<() => Promise<LoadedPublicKey[]>>()
        .mockResolvedValueOnce([])
        .mockResolvedValueOnce([key]);

      await publicKeyLoader.addKeySource({
        loadKeysFromSource,
      } as KeySource);

      const loadedKey = await publicKeyLoader.getLoadedPublicKey(
        "test",
        "test",
      );

      expect(loadKeysFromSource).toHaveBeenCalledTimes(2);
      expect(loadedKey).toStrictEqual(key);
    });
  });

  describe("reload protection", () => {
    const makeKey = (kid: string, x5t: string): LoadedPublicKey =>
      new LoadedPublicKey(
        kid,
        x5t,
        keyPair.publicKey,
        null as unknown as KeySource,
        "https://example.com",
        "RSA",
      );

    afterEach(() => {
      jest.useRealTimers();
    });

    it("should share one load between concurrent reloads and misses", async () => {
      let resolveLoad: (keys: LoadedPublicKey[]) => void = () => undefined;
      const loadKeysFromSource = jest
        .fn<() => Promise<LoadedPublicKey[]>>()
        .mockResolvedValueOnce([])
        .mockImplementationOnce(
          () => new Promise((resolve) => (resolveLoad = resolve)),
        );
      await publicKeyLoader.addKeySource({ loadKeysFromSource } as KeySource);

      const results = Promise.all([
        publicKeyLoader.getLoadedPublicKey("a", "a"),
        publicKeyLoader.getLoadedPublicKey("b", "b"),
        publicKeyLoader.getLoadedPublicKey("c", "c"),
      ]);
      resolveLoad([makeKey("a", "a")]);

      const [a, b] = await results;

      expect(loadKeysFromSource).toHaveBeenCalledTimes(2);
      expect(a?.kid).toBe("a");
      expect(b).toBeNull();
    });

    it("should throttle reloads on repeated unknown kid and allow after cooldown", async () => {
      jest.useFakeTimers({ now: 1_000_000 });
      const loadKeysFromSource = jest
        .fn<() => Promise<LoadedPublicKey[]>>()
        .mockResolvedValue([]);
      await publicKeyLoader.addKeySource({ loadKeysFromSource } as KeySource);

      expect(loadKeysFromSource).toHaveBeenCalledTimes(1);

      await publicKeyLoader.getLoadedPublicKey("x", "x");
      await publicKeyLoader.getLoadedPublicKey("x", "x");
      await publicKeyLoader.getLoadedPublicKey("y", "y");

      expect(loadKeysFromSource).toHaveBeenCalledTimes(2);

      jest.setSystemTime(1_000_000 + 9_999);
      await publicKeyLoader.getLoadedPublicKey("x", "x");

      expect(loadKeysFromSource).toHaveBeenCalledTimes(2);

      jest.setSystemTime(1_000_000 + 10_000);
      await publicKeyLoader.getLoadedPublicKey("x", "x");

      expect(loadKeysFromSource).toHaveBeenCalledTimes(3);
    });

    it("should still reload on explicit reloadKeys during cooldown", async () => {
      const loadKeysFromSource = jest
        .fn<() => Promise<LoadedPublicKey[]>>()
        .mockResolvedValue([]);
      await publicKeyLoader.addKeySource({ loadKeysFromSource } as KeySource);
      await publicKeyLoader.getLoadedPublicKey("x", "x");
      await publicKeyLoader.reloadKeys();

      expect(loadKeysFromSource).toHaveBeenCalledTimes(3);
    });

    it("should refresh x5t map and remove expired keys from both maps", async () => {
      const loadKeysFromSource = jest
        .fn<() => Promise<LoadedPublicKey[]>>()
        .mockResolvedValueOnce([makeKey("k1", "t1")])
        .mockResolvedValue([makeKey("k2", "t2")]);
      await publicKeyLoader.addKeySource({ loadKeysFromSource } as KeySource);

      await expect(
        publicKeyLoader.getLoadedPublicKey("k1", "t1"),
      ).resolves.not.toBeNull();

      await publicKeyLoader.reloadKeys();

      await expect(
        publicKeyLoader.getLoadedPublicKey("k2", "t2"),
      ).resolves.not.toBeNull();
      // Misses reload k2 only; k1 and t1 are gone from both maps
      await expect(
        publicKeyLoader.getLoadedPublicKey("k1", undefined),
      ).resolves.toBeNull();
      await expect(
        publicKeyLoader.getLoadedPublicKey("", "t1"),
      ).resolves.toBeNull();
    });

    it("should keep old keys when all sources fail", async () => {
      const key = makeKey("k1", "t1");
      const loadKeysFromSource = jest
        .fn<() => Promise<LoadedPublicKey[]>>()
        .mockResolvedValueOnce([key])
        .mockRejectedValueOnce(new Error("down"));
      await publicKeyLoader.addKeySource({ loadKeysFromSource } as KeySource);

      await publicKeyLoader.reloadKeys();

      await expect(
        publicKeyLoader.getLoadedPublicKey("k1", "t1"),
      ).resolves.toStrictEqual(key);
      await expect(
        publicKeyLoader.getLoadedPublicKey("", "t1"),
      ).resolves.toStrictEqual(key);
    });
  });
});
