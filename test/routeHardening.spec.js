"use strict";

// The PR #310 hardening of the native routes (patches 2 and 3): routes that must stay internal,
// what the approval prompts show, who may call what, and what reaches the logs.
const assert = require("node:assert/strict");
const { describe, it } = require("node:test");
const BN = require("bn.js");
const {
  AppEncryptionRequestDetails,
  AppEncryptionResponseDetails,
  AuthenticationResponseDetails,
  AuthenticationResponseOrdinalVDXFObject,
  CompactIAddressObject,
  DataDescriptor,
  GenericResponse,
  IdentityUpdateRequestDetails,
  R_ADDR_VERSION,
  SaplingExtendedSpendingKey,
  SaplingExtendedViewingKey,
  SaplingPaymentAddress,
  toBase58Check,
} = require("verus-typescript-primitives");
const { createApiAuthorizationRequest } = require("../routes/api/native/irreversibleActionPolicy");
const { nativeChainFromPayload } = require("../routes/api/native/protectedActionExecution");

const CHAIN = "VRSCTEST";
const USER_ID = "i5f5njYtso65186mo5WHMkRme9YG6hrZE2";
const APP_ID = "i5w5MuNik5NtLcYmNzcvaoixooEebB6MGV";
const PRIMARY = "RBKBg2ceBN1JS9srLgWpQXEE9ojNBt7dBF";
const SECOND_PRIMARY = toBase58Check(Buffer.alloc(20, 5), R_ADDR_VERSION);
const USER_ZADDRESS =
  "zs1anxaua04mnl7dz2mjpflhw0mt73uxy9rjac53lgduk02kh3lnf0hxufk9d76j5uep5j55f5h5rk";
const SEAL_ADDRESS = new SaplingPaymentAddress({
  d: Buffer.alloc(11, 1),
  pkD: Buffer.alloc(32, 2),
});

const MAIN = Object.freeze({
  callerBuiltin: true,
  callerAppId: "VERUS_DESKTOP_MAIN",
  irreversibleAuthorizationEnabled: true,
});
const CONSENT = Object.freeze({ ...MAIN, callerAppId: "VERUS_LOGIN_CONSENT_UI" });
const OTHER_PLUGIN = Object.freeze({ ...MAIN, callerAppId: "VERUS_PBAAS_VISUALIZER" });

// Well-formed test keys, so the real primitives parse them.
const testKey = (KeyClass) => {
  const key = new KeyClass();
  key.fromBuffer(Buffer.alloc(169, 3));
  return key.toKeyString(true);
};
const APP_VIEWING_KEY = testKey(SaplingExtendedViewingKey);
const APP_SPENDING_KEY = testKey(SaplingExtendedSpendingKey);

const SEALED = new DataDescriptor({
  flags: DataDescriptor.FLAG_ENCRYPTED_DATA,
  objectdata: Buffer.alloc(48, 3),
  epk: Buffer.alloc(32, 9),
}).toJson();

// Loads a route module against a fake Desktop API and records the HTTP routes it registers.
const load = (path, native = {}, extra = {}) => {
  const posts = new Map();
  const api = {
    native: { verusid: { generic: {}, identity: {}, login: {} }, ...native },
    setPost(url, handler, forceEncryption) {
      posts.set(url, { handler, forceEncryption });
    },
    ...extra,
  };
  const loaded = require(path);
  (loaded.default || loaded)(api);
  return { api, posts };
};

const callRoute = async (posts, url, body, apiHeader) => {
  let sent;
  await posts.get(url).handler(
    { body, api_header: apiHeader },
    { send(value) { sent = JSON.parse(value); } }
  );
  return sent;
};

const appKeysJson = ({ seal = true, spendingKey = false } = {}) => {
  const detail = new AppEncryptionRequestDetails({
    flags: new BN(0),
    encryptResponseToAddress: seal ? SEAL_ADDRESS : undefined,
    derivationNumber: new BN(4),
    requestID: CompactIAddressObject.fromAddress(USER_ID),
  });
  if (spendingKey) detail.flags = detail.flags.or(AppEncryptionRequestDetails.FLAG_RETURN_ESK);
  // As it arrives over HTTP: JSON, without undefined fields.
  return JSON.parse(JSON.stringify(detail.toJson()));
};

describe("routes that must stay internal", function () {
  const cases = [
    ["../routes/api/native/updateIdentity", "/native/update_identity", "update_identity"],
    ["../routes/api/native/zgetencryptionaddress", "/native/z_get_encryption_address", "z_get_encryption_address"],
    ["../routes/api/native/decryptdata", "/native/decrypt_data", "decrypt_data"],
  ];

  for (const [path, route, fn] of cases) {
    it(`${fn} is a Desktop function with no HTTP route`, function () {
      const { api, posts } = load(path);

      assert.strictEqual(posts.has(route), false);
      assert.strictEqual(typeof api.native[fn], "function");
    });
  }

  it("encrypt_app_encryption_response has no HTTP route", function () {
    const { api, posts } = load("../routes/api/native/verusid/generic/encryptAppEncryptionResponse");

    assert.strictEqual(posts.size, 0);
    assert.strictEqual(typeof api.native.verusid.generic.encrypt_app_encryption_response, "function");
  });
});

describe("secrets stay out of the logs", function () {
  const recordCalls = () => {
    const calls = [];
    return {
      calls,
      async callDaemon(coin, cmd, params, options) {
        calls.push({ cmd, options });
        return { mmrdescriptor_encrypted: { datadescriptors: [SEALED] } };
      },
    };
  };

  it("decrypt_data redacts its keys and the decrypted result", async function () {
    const daemon = recordCalls();
    const { api } = load("../routes/api/native/decryptdata", { callDaemon: daemon.callDaemon });

    await api.native.decrypt_data(CHAIN, { evk: "zxviews-secret" });
    assert.deepStrictEqual(daemon.calls, [{ cmd: "decryptdata", options: { redactLogs: true } }]);
  });

  it("sign_data passes callDaemon options through", async function () {
    const daemon = recordCalls();
    const { api } = load("../routes/api/native/signdata", { callDaemon: daemon.callDaemon });

    await api.native.sign_data(CHAIN, { address: USER_ID, message: "hi" }, { redactLogs: true });
    await api.native.sign_data(CHAIN, { address: USER_ID, message: "hi" });
    assert.deepStrictEqual(daemon.calls.map((call) => call.options), [{ redactLogs: true }, undefined]);
  });

  it("sealing app keys signs them without logging", async function () {
    const calls = [];
    const { api } = load("../routes/api/native/verusid/generic/encryptAppEncryptionResponse", {
      async sign_data(coin, params, options) {
        calls.push(options);
        return { mmrdescriptor_encrypted: { datadescriptors: [SEALED] } };
      },
    });
    const detail = AppEncryptionResponseDetails.fromJson({
      version: 1,
      incomingviewingkey: "1".repeat(64),
      extendedviewingkey: APP_VIEWING_KEY,
      address: SEAL_ADDRESS.toAddressString(),
    });

    await api.native.verusid.generic.encrypt_app_encryption_response(CHAIN, detail, USER_ID, USER_ZADDRESS);
    assert.deepStrictEqual(calls, [{ redactLogs: true }]);
  });
});

describe("app keys only leave Desktop sealed", function () {
  const createApi = () => {
    const sealedTo = [];
    const { api, posts } = load("../routes/api/native/verusid/generic/executeAppEncryptionRequest", {
      async get_identity() {
        return { identity: { identityaddress: USER_ID, privateaddress: USER_ZADDRESS } };
      },
      async z_get_encryption_address(coin, args) {
        return {
          address: SEAL_ADDRESS.toAddressString(),
          extendedviewingkey: APP_VIEWING_KEY,
          ivk: "4".repeat(64),
          ...(args.returnsecret ? { extendedspendingkey: APP_SPENDING_KEY } : {}),
        };
      },
    }, { loginConsentUi: { beginCallerDetail: () => null } });
    api.native.verusid.generic.encrypt_app_encryption_response = async (coin, detail, identity, zaddress) => {
      sealedTo.push({ identity, zaddress, hasSpendingKey: detail.extendedSpendingKey != null });
      return SEALED;
    };
    return { posts, sealedTo };
  };
  const ROUTE = "/native/verusid/generic/execute_app_encryption_request";
  const body = (detailJSON) => ({ chainTicker: CHAIN, detailJSON, fromID: USER_ID, toID: APP_ID });

  it("seals the keys to the request's own address and returns only the sealed data", async function () {
    const { posts, sealedTo } = createApi();

    const result = await callRoute(posts, ROUTE, body(appKeysJson({ spendingKey: true })));

    assert.deepStrictEqual(result, { msg: "success", result: SEALED });
    assert.deepStrictEqual(sealedTo, [
      { identity: USER_ID, zaddress: SEAL_ADDRESS.toAddressString(), hasSpendingKey: true },
    ]);
    assert.doesNotMatch(JSON.stringify(result), /secret-extended-key|zxviewtestsapling/);
  });

  it("refuses a request with no address to seal the keys to", async function () {
    const { posts, sealedTo } = createApi();

    const result = await callRoute(posts, ROUTE, body(appKeysJson({ seal: false })));

    assert.strictEqual(result.msg, "error");
    assert.match(result.result, /must specify encryptResponseToAddress/);
    assert.strictEqual(sealedTo.length, 0);
  });
});

describe("identity update requests keep Desktop able to sign", function () {
  const createApi = (current) => {
    const updates = [];
    const { api } = load("../routes/api/native/verusid/identity/executeIdentityUpdateRequest", {
      async get_identity() {
        return {
          identity: {
            identityaddress: USER_ID,
            primaryaddresses: [PRIMARY],
            minimumsignatures: 1,
            privateaddress: USER_ZADDRESS,
            ...current,
          },
        };
      },
      async z_get_encryption_address() {
        return { address: USER_ZADDRESS, ivk: "4".repeat(64), extendedviewingkey: "zxviews" };
      },
      async update_identity(coin, json) {
        updates.push(json);
        return "txid";
      },
    });
    return { api, updates };
  };
  const update = (changes) =>
    IdentityUpdateRequestDetails.fromCLIJson(
      { name: "sub", parent: APP_ID, ...changes },
      { requestid: CompactIAddressObject.fromAddress(USER_ID).toJson() }
    );

  it("updates a single-signature identity that stays single-signature", async function () {
    const { api, updates } = createApi();

    await api.native.verusid.identity.execute_identity_update_request(CHAIN, update({ primaryaddresses: [SECOND_PRIMARY] }));
    assert.strictEqual(updates.length, 1);
  });

  it("refuses an update that would make the identity multisig", async function () {
    const { api, updates } = createApi();

    await assert.rejects(
      api.native.verusid.identity.execute_identity_update_request(
        CHAIN,
        update({ primaryaddresses: [PRIMARY, SECOND_PRIMARY], minimumsignatures: 2 })
      ),
      /one primary address and one required signature/
    );
    assert.strictEqual(updates.length, 0);
  });

  it("refuses to update an identity that is already multisig", async function () {
    const { api, updates } = createApi({ primaryaddresses: [PRIMARY, SECOND_PRIMARY], minimumsignatures: 2 });

    await assert.rejects(
      api.native.verusid.identity.execute_identity_update_request(CHAIN, update({})),
      /one primary address and one required signature/
    );
    assert.strictEqual(updates.length, 0);
  });
});

describe("approval prompts show what is approved", function () {
  const detailOf = (route, body, context = MAIN) =>
    JSON.parse(
      createApiAuthorizationRequest(route, body, context).detail.split("Details:\n")[1].split("\n\nIf you")[0]
    );

  it("sign_data shows readable text, its size and hash, never raw hex", function () {
    const shown = detailOf("/native/sign_data", {
      chainTicker: CHAIN,
      params: { address: USER_ID, messagehex: Buffer.from("hello lab").toString("hex"), vdxfdata: {} },
    });

    assert.strictEqual(shown.messageText, "hello lab");
    assert.strictEqual(shown.messageBytes, 9);
    assert.match(shown.messageSha256, /^[0-9a-f]{64}$/);
    assert.deepStrictEqual(shown.otherParams, ["vdxfdata"]);
    assert.strictEqual(shown.signingAddress, USER_ID);
  });

  it("an identity update lists what changes, and content by key only", function () {
    const shown = detailOf("/native/verusid/identity/execute_identity_update_request", {
      chainTicker: CHAIN,
      detailJSON: {
        identity: {
          name: "sub",
          primaryaddresses: [SECOND_PRIMARY],
          contentmultimap: { [APP_ID]: [{ data: "very large content" }] },
        },
      },
    });

    assert.deepStrictEqual(shown.identity.primaryAddresses, [SECOND_PRIMARY]);
    assert.deepStrictEqual(shown.changedFields, ["contentmultimap", "name", "primaryaddresses"]);
    assert.deepStrictEqual(shown.contentKeys, [APP_ID]);
    assert.doesNotMatch(JSON.stringify(shown), /very large content/);
  });

  it("app keys show the app, the identity, the spending key and the seal address", function () {
    const shown = detailOf("/native/verusid/generic/execute_app_encryption_request", {
      chainTicker: CHAIN,
      fromID: USER_ID,
      toID: APP_ID,
      detailJSON: appKeysJson({ spendingKey: true }),
    });

    assert.strictEqual(shown.yourIdentity, USER_ID);
    assert.strictEqual(shown.appScope, APP_ID);
    assert.strictEqual(shown.spendingKeyIncluded, "Yes");
    assert.strictEqual(shown.sealedToAddress, SEAL_ADDRESS.toAddressString());
  });

  it("a gift card claim shows the amounts it must still find", function () {
    const expectedCurrencies = [{ currencyId: "iJhCezBExJHvtyH3fGhNnt2NhU4Ztkf2yq", name: "VRSCTEST", amount: "1.5" }];
    const shown = detailOf("/native/verusid/generic/claim_spendable_key", {
      chainTicker: CHAIN,
      request: "00",
      password: "card password",
      detailIndex: 0,
      destinationAddress: PRIMARY,
      expectedCurrencies,
    });

    assert.deepStrictEqual(shown.expectedCurrencies, expectedCurrencies);
    assert.doesNotMatch(JSON.stringify(shown), /card password/);
  });

  it("refuses a generic response that is not hex before any prompt", function () {
    assert.throws(
      () => createApiAuthorizationRequest("/native/verusid/generic/sign_generic_response", { chainTicker: CHAIN, response: "zz" }, MAIN),
      /not valid hex/
    );
  });

  it("shows who signs a generic response and which request it answers", function () {
    const response = new GenericResponse({
      requestHash: Buffer.alloc(32, 7),
      details: [
        new AuthenticationResponseOrdinalVDXFObject({
          data: new AuthenticationResponseDetails({
            requestID: CompactIAddressObject.fromAddress(USER_ID),
          }),
        }),
      ],
    });
    const shown = detailOf("/native/verusid/generic/sign_generic_response", {
      chainTicker: CHAIN,
      response: response.toBuffer().toString("hex"),
    });

    assert.strictEqual(shown.requestHash, "07".repeat(32));
    assert.strictEqual(shown.signingIdentity, "Missing");
    assert.strictEqual(shown.detailCount, 1);
  });
});

describe("who may call the protected routes", function () {
  const routes = [
    "/native/sign_data",
    "/native/verusid/generic/sign_generic_response",
    "/native/verusid/generic/claim_spendable_key",
    "/native/verusid/generic/execute_app_encryption_request",
    "/native/verusid/identity/execute_identity_update_request",
  ];

  for (const route of routes) {
    it(`${route} refuses other plugins, even with prompts turned off`, function () {
      assert.throws(() => createApiAuthorizationRequest(route, {}, OTHER_PLUGIN));
      assert.throws(() =>
        createApiAuthorizationRequest(route, {}, { ...OTHER_PLUGIN, irreversibleAuthorizationEnabled: false })
      );
    });
  }

  it("the consent window can only sign a generic response for its focused request", function () {
    assert.throws(
      () => createApiAuthorizationRequest("/native/verusid/generic/sign_generic_response", {}, { ...CONSENT, loginConsentSessionAvailable: false }),
      /No matching focused login-consent request/
    );
    assert.ok(
      createApiAuthorizationRequest("/native/verusid/generic/sign_generic_response", {}, { ...CONSENT, loginConsentSessionAvailable: true })
    );
  });

  it("takes the chain of a generic response only from chainTicker", function () {
    assert.strictEqual(
      nativeChainFromPayload("/native/verusid/generic/sign_generic_response", { chainTicker: CHAIN, chain: "VRSC", coin: "VRSC" }),
      CHAIN
    );
  });
});

describe("saved credentials", function () {
  const createApi = (pendingScopes) => {
    const reads = [];
    const { api, posts } = load("../routes/api/native/credentials/getCredentials", {}, {
      loginConsentUi: { hasPendingCredentialScope: (scope) => pendingScopes.includes(scope) },
    });
    api.native.get_credentials_by_scope = async (coin, address, scope) => {
      reads.push(scope);
      return [];
    };
    return { posts, reads };
  };
  const ROUTE = "/native/get_credentials_by_scope";
  const body = { coin: CHAIN, address: USER_ID, scope: APP_ID };

  it("only travel over the encrypted API channel", function () {
    assert.strictEqual(createApi([]).posts.get(ROUTE).forceEncryption, true);
  });

  it("go to the consent window only for the app of its focused request", async function () {
    const consent = { app_id: "VERUS_LOGIN_CONSENT_UI", builtin: true };
    const other = createApi(["iOtherApp"]);
    const own = createApi([APP_ID]);

    assert.strictEqual((await callRoute(other.posts, ROUTE, body, consent)).msg, "error");
    assert.deepStrictEqual(other.reads, []);
    assert.strictEqual((await callRoute(own.posts, ROUTE, body, consent)).msg, "success");
  });

  it("go to the main window, and never to other plugins", async function () {
    const { posts, reads } = createApi([]);

    assert.strictEqual((await callRoute(posts, ROUTE, body, { app_id: "VERUS_DESKTOP_MAIN", builtin: true })).msg, "success");
    assert.strictEqual((await callRoute(posts, ROUTE, body, { app_id: "VERUS_PBAAS_VISUALIZER", builtin: true })).msg, "error");
    assert.strictEqual((await callRoute(posts, ROUTE, body, { app_id: "VERUS_LOGIN_CONSENT_UI", builtin: false })).msg, "error");
    assert.strictEqual(reads.length, 1);
  });
});
