"use strict";

const assert = require("node:assert/strict");
const { describe, it } = require("node:test");
const BN = require("bn.js");
const {
  AppEncryptionRequestDetails,
  AppEncryptionRequestOrdinalVDXFObject,
  CompactIAddressObject,
  GENERIC_REQUEST_DEEPLINK_VDXF_KEY,
  GenericRequest,
  IdentityUpdateRequestDetails,
  LOGIN_CONSENT_REQUEST_VDXF_KEY,
  LoginConsentRequest,
  IdentityUpdateRequestOrdinalVDXFObject,
  SaplingPaymentAddress,
} = require("verus-typescript-primitives");

const CONSENT = { api_header: { app_id: "VERUS_LOGIN_CONSENT_UI", builtin: true } };
const MAIN = { api_header: { app_id: "VERUS_DESKTOP_MAIN", builtin: true } };
const REQUEST_ID = "i5f5njYtso65186mo5WHMkRme9YG6hrZE2";

const appKeysDetail = (derivationNumber) =>
  new AppEncryptionRequestDetails({
    flags: new BN(0),
    encryptResponseToAddress: new SaplingPaymentAddress({
      d: Buffer.alloc(11, 1),
      pkD: Buffer.alloc(32, 2),
    }),
    derivationNumber: new BN(derivationNumber),
    requestID: CompactIAddressObject.fromAddress(REQUEST_ID),
  });

const identityUpdateDetail = () =>
  IdentityUpdateRequestDetails.fromCLIJson(
    { name: "sub", parent: REQUEST_ID, primaryaddresses: ["RBKBg2ceBN1JS9srLgWpQXEE9ojNBt7dBF"] },
    { requestid: CompactIAddressObject.fromAddress(REQUEST_ID).toJson() }
  );

// Opens a consent window for a request holding one app keys and one identity update detail.
// sealed: whether the request names an encryptResponseToAddress for its answer.
const openWindow = async ({ sealed = false } = {}) => {
  let focused = true;
  const window = {
    id: 7,
    isDestroyed: () => false,
    isVisible: () => true,
    isFocused: () => focused,
    once() {},
    webContents: { isDestroyed: () => false, send() {} },
  };
  const api = {
    native: { verusid: { login: {}, provision: {} } },
    log() {},
    setPost() {},
    startPlugin(id, builtin, onComplete, onFinishLoad) {
      onFinishLoad(window);
    },
  };
  require("../routes/api/plugin/builtin/loginconsentui")(api, {
    httpClient: { async post() {} },
    shell: { async openExternal() {} },
  });

  const request = new GenericRequest({
    details: [
      new AppEncryptionRequestOrdinalVDXFObject({ data: appKeysDetail(0) }),
      new IdentityUpdateRequestOrdinalVDXFObject({ data: identityUpdateDetail() }),
    ],
    // On behalf of an app, so the window has a credential scope (snapshotDeeplinkRequest).
    appOrDelegatorID: CompactIAddressObject.fromAddress(REQUEST_ID),
    encryptResponseToAddress: sealed
      ? new SaplingPaymentAddress({ d: Buffer.alloc(11, 4), pkD: Buffer.alloc(32, 5) })
      : undefined,
    flags: GenericRequest.BASE_FLAGS.or(GenericRequest.FLAG_IS_TESTNET),
  });
  api.loginConsentUi.deeplink(
    { id: GENERIC_REQUEST_DEEPLINK_VDXF_KEY.vdxfid, data: request.toBuffer().toString("hex") },
    { id: "VERUS_DESKTOP_MAIN", search_builtin: true }
  ).catch(() => {});
  await new Promise((resolve) => setImmediate(resolve));

  return { api, blur: () => { focused = false; } };
};

describe("execute routes only run details of the focused request", function () {
  it("lets the consent window execute each detail of its request once", async function () {
    const { api } = await openWindow();
    const appKeys = appKeysDetail(0).toJson();
    const update = identityUpdateDetail().toJson();

    const claim = api.loginConsentUi.beginCallerDetail(CONSENT, "app-encryption", appKeys);
    claim.consume();
    assert.throws(
      () => api.loginConsentUi.beginCallerDetail(CONSENT, "app-encryption", appKeys),
      /not part of the focused login-consent request/
    );

    api.loginConsentUi.beginCallerDetail(CONSENT, "identity-update", update).consume();
    assert.throws(
      () => api.loginConsentUi.beginCallerDetail(CONSENT, "identity-update", update),
      /not part of the focused/
    );
  });

  it("puts a detail back when executing it failed", async function () {
    const { api } = await openWindow();
    const appKeys = appKeysDetail(0).toJson();

    api.loginConsentUi.beginCallerDetail(CONSENT, "app-encryption", appKeys).release();
    api.loginConsentUi.beginCallerDetail(CONSENT, "app-encryption", appKeys).consume();
  });

  it("refuses a detail the request does not hold, or an unfocused window", async function () {
    const { api, blur } = await openWindow();

    assert.throws(
      () => api.loginConsentUi.beginCallerDetail(CONSENT, "app-encryption", appKeysDetail(5).toJson()),
      /not part of the focused/
    );
    blur();
    assert.throws(
      () => api.loginConsentUi.beginCallerDetail(CONSENT, "app-encryption", appKeysDetail(0).toJson()),
      /not part of the focused/
    );
  });

  it("leaves the main window to the native prompt", async function () {
    const { api } = await openWindow();

    assert.strictEqual(
      api.loginConsentUi.beginCallerDetail(MAIN, "app-encryption", appKeysDetail(5).toJson()),
      null
    );
  });

  it("only lets a window read saved credentials if its answer must leave encrypted", async function () {
    const plain = await openWindow();
    const sealed = await openWindow({ sealed: true });

    assert.strictEqual(plain.api.loginConsentUi.hasPendingCredentialScope(REQUEST_ID), false);
    assert.strictEqual(sealed.api.loginConsentUi.hasPendingCredentialScope(REQUEST_ID), true);
  });

  it("gives a v1 login window no saved credentials, since it can't ask for encryption", async function () {
    const api = {
      native: { verusid: { login: {}, provision: {} } },
      log() {},
      setPost() {},
      startPlugin(id, builtin, onComplete, onFinishLoad) {
        onFinishLoad({
          id: 8,
          isDestroyed: () => false,
          isVisible: () => true,
          isFocused: () => true,
          once() {},
          webContents: { isDestroyed: () => false, send() {} },
        });
      },
    };
    require("../routes/api/plugin/builtin/loginconsentui")(api, {
      httpClient: { async post() {} },
      shell: { async openExternal() {} },
    });
    const login = new LoginConsentRequest({
      system_id: "i5w5MuNik5NtLcYmNzcvaoixooEebB6MGV",
      signing_id: REQUEST_ID,
      challenge: { challenge_id: REQUEST_ID, requested_access: [], created_at: 1664382484 },
    });
    api.loginConsentUi
      .deeplink(
        { id: LOGIN_CONSENT_REQUEST_VDXF_KEY.vdxfid, data: login },
        { id: "VERUS_DESKTOP_MAIN", search_builtin: true }
      )
      .catch(() => {});
    await new Promise((resolve) => setImmediate(resolve));

    assert.strictEqual(api.loginConsentUi.hasPendingCredentialScope(REQUEST_ID), false);
  });
});
